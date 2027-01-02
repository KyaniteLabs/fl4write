"""Scale acceptance tests for #6 (S1–S4) and QUALITY-LOOP §7 (G7).

Exercises:
- S1: Hypothesis property test across synthetic fleets up to 400 configs
  (mixed hot/warm/cold/corrupt/missing/duplicate + bounded start jitter).
- S2: `tiers --plan` emits `est_cycle_s` (900 s default while unknown, p80
  once `cycle_repo` events exist), respects `--pool`, alerts above 3600 s.
- S3 + S4 / G7: extracts the real `run_one()` function from `run-cycle.sh` and
  runs 8 concurrent worker processes via `xargs -0 -P 8` with a CLI shim
  (success with findings, exit-1 failure, crash without cycle line), plus an
  8-process 20 KiB payload concurrency test pinning tear-free flock appends.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st
import pytest

from fl4write import telemetry, tiers

ROOT = Path(__file__).resolve().parent.parent


def _extract_run_one() -> str:
    src = (ROOT / "run-cycle.sh").read_text(encoding="utf-8")
    m = re.search(r"(?ms)^run_one\(\) \{.*?^\}", src)
    assert m, "run_one() not found in run-cycle.sh"
    return m.group(0)


class TestS1NoStarvationProperty:
    @given(
        n_repos=st.integers(min_value=1, max_value=400),
        jitter_s=st.integers(min_value=0, max_value=300),
        seed=st.integers(min_value=0, max_value=10_000),
    )
    @settings(max_examples=8, deadline=None)
    def test_synthetic_fleet_never_starves_and_fails_safe(self, n_repos: int, jitter_s: int, seed: int):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            old_dir = tiers.STATE_DIR
            tiers.STATE_DIR = state_dir
            try:
                now = 1_800_000_000
                configs: list[tuple[str, str, bool]] = []
                pushed: dict[str, float] = {}
                expected_tier: dict[str, str] = {}
                for i in range(n_repos):
                    repo = f"KyaniteLabs/s1-{seed}-{i}"
                    fname = f"r{i}.fl4write.yaml"
                    kind = (i + seed) % 5
                    if kind == 0:
                        configs.append((fname, repo, True))
                        pushed[repo] = now - 600
                        (state_dir / f"{repo.replace('/', '__')}.state.json").write_text(
                            '{"version": 1, "prs": {}}', encoding="utf-8")
                        expected_tier[repo] = "hot"
                    elif kind == 1:
                        configs.append((fname, repo, False))
                        (state_dir / f"{repo.replace('/', '__')}.state.json").write_text(
                            '{"version": 1, "prs": {}}', encoding="utf-8")
                        expected_tier[repo] = "warm"
                    elif kind == 2:
                        configs.append((fname, repo, True))
                        pushed[repo] = now - 30 * 86400
                        (state_dir / f"{repo.replace('/', '__')}.state.json").write_text(
                            '{"version": 1, "prs": {}}', encoding="utf-8")
                        expected_tier[repo] = "cold"
                    elif kind == 3:
                        configs.append((fname, repo, True))
                        (state_dir / f"{repo.replace('/', '__')}.state.json").write_text(
                            "{corrupt", encoding="utf-8")
                        expected_tier[repo] = "warm"
                    else:
                        configs.append((fname, repo, True))
                        expected_tier[repo] = "hot"  # bootstrap (no state, never cycled)
                # Duplicate of the first config must alert, never double-schedule.
                configs.append(("dup.fl4write.yaml", configs[0][1], configs[0][2]))
                seen_at: dict[str, list[int]] = {}
                dup_alerted = False
                unknown_alerted = False
                for h in range(49):
                    t = now + h * 3600 + ((h * 37 + seed) % (jitter_s + 1) if jitter_s else 0)
                    pm = {r: t - 600 if expected_tier[r] == "hot" else t - 30 * 86400 for r in pushed}
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        due = tiers.due(configs, now=t, pushed_map=pm)
                    out = buf.getvalue()
                    dup_alerted = dup_alerted or ("ALERT: duplicate config" in out)
                    unknown_alerted = unknown_alerted or ("UNKNOWN" in out)
                    assert "dup.fl4write.yaml" not in due
                    for fn in due:
                        repo = configs[int(fn[1:].split(".")[0])][1]
                        seen_at.setdefault(repo, []).append(t)
                assert dup_alerted
                if n_repos >= 4:
                    assert unknown_alerted
                for repo, tier in expected_tier.items():
                    times = seen_at.get(repo, [])
                    assert times, f"{repo} ({tier}) was never scheduled in 49h"
                    bound = tiers.TIER_CADENCE_S[tier] + 3600
                    for a, b in zip(times, times[1:], strict=False):
                        assert (b - a) <= bound, f"{repo} ({tier}) gap {b - a} > {bound}"
            finally:
                tiers.STATE_DIR = old_dir


class TestS2PlanEstimate:
    def test_default_900s_estimate_and_alert_above_3600(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
        monkeypatch.delenv("FL4WRITE_TELEMETRY", raising=False)
        monkeypatch.setattr(tiers, "_probe_pushed", lambda *a, **k: {})
        cfgs = []
        for i in range(17):
            p = tmp_path / f"r{i}.fl4write.yaml"
            p.write_text(
                f"repo: KyaniteLabs/est-{i}\n"
                "forges:\n"
                "  origin: {role: primary, api_base: https://git.kyanitelabs.tech/api/v1, token_env: T}\n"
                "model: {endpoint: http://127.0.0.1:9/v1/chat/completions, model: m, key_env: ''}\n"
                "bot_login: fl4write\n",
                encoding="utf-8",
            )
            cfgs.append(str(p))
        monkeypatch.setattr(sys, "argv", ["fl4write.tiers", "--plan", "--pool", "4", *cfgs])
        assert tiers.main() == 0
        plan = json.loads(capsys.readouterr().out)
        assert plan["est_cycle_s"] == pytest.approx(17 * 900 / 4)
        assert any("exceeds 3600s hourly budget" in a for a in plan["alerts"])

    def test_uses_measured_p80_from_cycle_repo_telemetry(self, tmp_path, monkeypatch, capsys):
        tel_file = tmp_path / "telemetry.jsonl"
        rows = [json.dumps({"kind": "cycle_repo", "repo": f"KyaniteLabs/r{i}", "duration_s": d,
                            "findings": 0, "ok": True})
                for i, d in enumerate([10.0, 20.0, 30.0, 40.0, 100.0])]
        # Ignored junk/non-positive/bool values must not poison p80.
        rows.append(json.dumps({"kind": "cycle_repo", "repo": "KyaniteLabs/bad", "duration_s": True, "ok": True}))
        rows.append(json.dumps({"kind": "cycle_repo", "repo": "KyaniteLabs/zero", "duration_s": 0, "ok": True}))
        tel_file.write_text("\n".join(rows) + "\n", encoding="utf-8")
        monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tel_file))
        monkeypatch.setattr(telemetry, "_STREAM", None)
        monkeypatch.setattr(telemetry, "_STREAM_ENV", None)
        monkeypatch.setattr(tiers, "_probe_pushed", lambda *a, **k: {})
        cfgs = []
        for i in range(4):
            p = tmp_path / f"m{i}.fl4write.yaml"
            p.write_text(
                f"repo: KyaniteLabs/m-{i}\n"
                "forges:\n"
                "  origin: {role: primary, api_base: https://git.kyanitelabs.tech/api/v1, token_env: T}\n"
                "model: {endpoint: http://127.0.0.1:9/v1/chat/completions, model: m, key_env: ''}\n"
                "bot_login: fl4write\n",
                encoding="utf-8",
            )
            cfgs.append(str(p))
        monkeypatch.setattr(sys, "argv", ["fl4write.tiers", "--plan", "--pool", "2", *cfgs])
        assert tiers.main() == 0
        plan = json.loads(capsys.readouterr().out)
        # p80 of [10, 20, 30, 40, 100] at pos=3.2 -> 40 + 0.2*(100-40) = 52.0
        assert plan["est_cycle_s"] == pytest.approx(4 * 52.0 / 2)
        assert not any("exceeds 3600s hourly budget" in a for a in plan["alerts"])


class TestS3S4RealRunnerWriters:
    def test_emit_cycle_repo_cli_and_validation(self, tmp_path):
        tel_file = tmp_path / "tel.jsonl"
        env = {**os.environ, "HOME": str(tmp_path), "FL4WRITE_TELEMETRY": str(tel_file)}
        cp = subprocess.run(
            [sys.executable, "-m", "fl4write.telemetry", "--emit-cycle-repo",
             "--repo", "KyaniteLabs/demo", "--duration-s", "12.345",
             "--findings", "3", "--ok", "1"],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )
        assert cp.returncode == 0, cp.stderr
        ev = json.loads(tel_file.read_text(encoding="utf-8").strip())
        assert ev["kind"] == "cycle_repo"
        assert ev["repo"] == "KyaniteLabs/demo"
        assert ev["duration_s"] == pytest.approx(12.345)
        assert ev["findings"] == 3 and ev["ok"] is True

        bad = subprocess.run(
            [sys.executable, "-m", "fl4write.telemetry", "--emit-cycle-repo",
             "--repo", "KyaniteLabs/demo", "--ok", "maybe"],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )
        assert bad.returncode == 2

    def test_emit_cycle_repo_in_process_and_edge_cases(self, tmp_path, monkeypatch, capsys):
        tel_file = tmp_path / "inproc.jsonl"
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tel_file))
        monkeypatch.setattr(telemetry, "_STREAM", None)
        monkeypatch.setattr(telemetry, "_STREAM_ENV", None)
        assert telemetry.main(["--emit-cycle-repo", "--repo", "KyaniteLabs/demo", "--duration-s", "1.25", "--findings", "2", "--ok", "1"]) == 0
        assert telemetry.main(["--emit-cycle-repo", "--repo", "KyaniteLabs/demo", "--duration-s", "nan", "--ok", "true"]) == 0
        assert telemetry.main(["--emit-cycle-repo", "--repo", "KyaniteLabs/demo", "--duration-s", "-5", "--ok", "false"]) == 0
        assert telemetry.main(["--emit-cycle-repo", "--repo", "KyaniteLabs/demo", "--duration-s", "bad", "--ok", "0"]) == 0
        assert telemetry.main(["--emit-cycle-repo", "--repo", "KyaniteLabs/demo", "--ok", "bogus"]) == 2
        assert "invalid boolean value" in capsys.readouterr().err
        with tel_file.open("a", encoding="utf-8") as fh:
            fh.write("{bad json\n")
            fh.write(json.dumps({"kind": "other", "duration_s": 99.0}) + "\n")
        events = [json.loads(ln) for ln in tel_file.read_text(encoding="utf-8").splitlines()[:4]]
        assert [e["duration_s"] for e in events] == [1.25, 0.0, 0.0, 0.0]
        assert [e["ok"] for e in events] == [True, True, False, False]
        assert telemetry.cycle_repo_durations() == [1.25]
        assert tiers._percentile([42.0], 0.80) == 42.0
        assert tiers.estimate_cycle_s(1, pool=2, p80_s=100.0) == (50.0, 100.0, 0)
        monkeypatch.delenv("FL4WRITE_TELEMETRY", raising=False)
        monkeypatch.setattr(tiers, "STATE_DIR", tmp_path / "missing-dir")
        assert tiers._p80_cycle_s() == (900.0, 0)

    def test_eight_runner_workers_emit_eight_intact_cycle_repo_lines(self, tmp_path):
        run_one_src = _extract_run_one()
        logs_dir = tmp_path / "logs"
        logs_dir.mkdir()
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        tel_file = tmp_path / "telemetry.jsonl"
        runner_log = tmp_path / "runner.log"
        # Portable `timeout` shim (macOS lacks GNU timeout).
        timeout_shim = bin_dir / "timeout"
        timeout_shim.write_text("#!/bin/bash\nshift 3\nexec \"$@\"\n", encoding="utf-8")
        timeout_shim.chmod(timeout_shim.stat().st_mode | stat.S_IXUSR)
        # Shim fl4write.cli only; fl4write.telemetry runs for REAL.
        fake_pkg = tmp_path / "shim" / "fl4write"
        fake_pkg.mkdir(parents=True)
        (fake_pkg / "__init__.py").write_text(
            f"__path__ = [__file__.rsplit('/', 1)[0], {str(ROOT / 'fl4write')!r}]\n",
            encoding="utf-8",
        )
        (fake_pkg / "cli.py").write_text(
            "import sys, time\n"
            "cfg = sys.argv[1]\n"
            "time.sleep(0.05)\n"
            "if 'fail' in cfg:\n"
            "    print('boom', file=sys.stderr)\n"
            "    raise SystemExit(1)\n"
            "if 'crash' in cfg:\n"
            "    raise SystemExit(137)\n"
            "idx = int(cfg.split('ok-')[1].split('.')[0])\n"
            "print(f'fl4write cycle: repo=KyaniteLabs/w{idx} scanned=1 reviewed=1 findings={idx}')\n",
            encoding="utf-8",
        )
        configs = [f"ok-{i}.fl4write.yaml" for i in range(6)] + ["fail-6.fl4write.yaml", "crash-7.fl4write.yaml"]
        for c in configs:
            slug = c.split(".")[0].replace("-", "")
            (tmp_path / c).write_text(f"repo: KyaniteLabs/{slug}\n", encoding="utf-8")
        driver = tmp_path / "driver.sh"
        driver.write_text(
            "#!/bin/bash\nset -uo pipefail\n"
            + run_one_src
            + "\nexport -f run_one\nexport LOG\n"
            "printf '%s\\0' \"$@\" | xargs -0 -P 8 -I{} bash -c 'run_one \"$@\"' _ {}\n",
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "HOME": str(tmp_path),
            "LOG": str(runner_log),
            "FL4WRITE_TELEMETRY": str(tel_file),
            "PATH": f"{bin_dir}:{Path(sys.executable).parent}:{os.environ.get('PATH', '')}",
            "PYTHONPATH": str(tmp_path / "shim"),
        }
        cp = subprocess.run(["bash", str(driver), *configs], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30, check=False)
        assert cp.returncode == 0, cp.stderr
        lines = tel_file.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 8, lines
        events = [json.loads(ln) for ln in lines]
        assert all(ev["kind"] == "cycle_repo" and ev["duration_s"] >= 0.0 for ev in events)
        by_repo = {ev["repo"]: ev for ev in events}
        assert len(by_repo) == 8
        for i in range(6):
            ev = by_repo[f"KyaniteLabs/w{i}"]
            assert ev["ok"] is True and ev["findings"] == i
        assert by_repo["KyaniteLabs/fail6"]["ok"] is False and by_repo["KyaniteLabs/fail6"]["findings"] == -1
        assert by_repo["KyaniteLabs/crash7"]["ok"] is False and by_repo["KyaniteLabs/crash7"]["findings"] == -1

    def test_eight_processes_large_payload_never_tear(self, tmp_path):
        """Lines > 8 KiB exceed PIPE_BUF and Python's io buffer; flock serializes them."""
        tel_file = tmp_path / "large.jsonl"
        snippet = (
            "import sys, time\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from fl4write import telemetry\n"
            "while time.time() < float(sys.argv[2]): time.sleep(0.001)\n"
            "telemetry.emit('cycle_repo', repo=sys.argv[1], duration_s=1.0, findings=0, ok=True, pad='x'*20000)\n"
        )
        start = time.time() + 0.5
        env = {**os.environ, "HOME": str(tmp_path), "FL4WRITE_TELEMETRY": str(tel_file)}
        procs = [subprocess.Popen([sys.executable, "-c", snippet, f"KyaniteLabs/p{i}", repr(start)],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                 for i in range(8)]
        for p in procs:
            assert p.wait(timeout=30) == 0
        lines = tel_file.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 8
        repos = sorted(json.loads(ln)["repo"] for ln in lines)
        assert repos == [f"KyaniteLabs/p{i}" for i in range(8)]
