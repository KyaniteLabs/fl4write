"""Offline unit tests for zero-inference hardening, FP gates, SARIF, and fleet audit."""

from __future__ import annotations

import importlib.util
import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from fl4write import analyzer, analyzer_gates, cli, comorbidity, config, engine, reliability
from fl4write.models import Finding, PullRequest
from fl4write.reliability_corpus_v3 import CLEAN_CASES_V3, DEFECT_CASES_V3


def _make_config(tmp_path: Path, **overrides) -> config.RepoConfig:
    data = {
        "repo": "KyaniteLabs/fl4write",
        "forges": {
            "forgejo": {
                "role": "primary",
                "api_base": "https://git.kyanitelabs.tech/api/v1",
                "token_env": "CODESITTER_FORGEJO_TOKEN",
            }
        },
        "model": {
            "endpoint": "http://127.0.0.1:8908/v1/chat/completions",
            "model": "qwen-test",
            "key_env": "",
            "temperature": 0.2,
            "max_tokens": 1000,
        },
        "review": {
            "security": "Flag unsafe transports and command injection.",
            "testing-quality": "Logic changes ship with tests.",
        },
        "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
        "static_checks": True,
        "static_guard_exceptions": ["OutOfBoundsWrite", "TelemetryCustodyError"],
        "static_guard_bases": ["RuntimeError"],  # this repository's law (fl4write.fl4write.yaml); the v3 corpus is about it
        "comorbidity_sweep": False,
        "shadow": False,
        "bot_login": "fl4write",
    }
    data.update(overrides)
    return config.RepoConfig.model_validate(data)


def _synth_diff(files: dict[str, str]) -> str:
    chunks: list[str] = []
    for rel, body in sorted(files.items()):
        lines = body.splitlines()
        chunks.append(f"diff --git a/{rel} b/{rel}")
        chunks.append("--- /dev/null")
        chunks.append(f"+++ b/{rel}")
        chunks.append(f"@@ -0,0 +1,{len(lines)} @@")
        chunks.extend(f"+{ln}" for ln in lines)
    return "\n".join(chunks) + "\n"


def _load_fleet_audit_module():
    path = Path(__file__).resolve().parent.parent / "tools" / "fleet-config-audit.py"
    spec = importlib.util.spec_from_file_location("fleet_config_audit", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeForge:
    name = "forgejo"
    bot_login = "fl4write"

    def __init__(self, pr: PullRequest) -> None:
        self._pr = pr
        self.comments: list[str] = []

    def list_open_prs(self, repo: str) -> list[PullRequest]:
        return [self._pr]

    def get_file(self, repo: str, path: str, ref: str) -> str | None:
        return None

    def get_persistent_comment(self, repo: str, number: int):
        return None

    def create_comment(self, repo: str, number: int, body: str) -> None:
        self.comments.append(body)

    def update_comment(self, repo: str, number: int, comment_id: int, body: str) -> None:
        self.comments.append(body)


def test_cli_static_only_flag_and_engine_skips_llm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert cli._parse_argv(["cli", "cfg.yaml", "--static-only"]) == ("cfg.yaml", False, False, False, False, None)
    cfg = _make_config(tmp_path)
    overridden = cli._apply_flag_overrides(cfg, live=True, omni=False, static_only=True)
    assert overridden.static_only is True
    assert overridden.static_checks is True
    assert overridden.shadow is False

    pr = PullRequest(forge="forgejo", number=7, repo="KyaniteLabs/fl4write", title="probe", head_sha="a" * 40)
    forge = _FakeForge(pr)
    monkeypatch.setattr(engine, "_bind_adapters", lambda _cfg: (forge, []))
    monkeypatch.setattr(engine, "_mirror_shas", lambda *_a, **_kw: set())
    monkeypatch.setattr(analyzer, "analyze", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("LLM must not run")))

    diff = _synth_diff({
        "fl4write/probe.py": (
            "import subprocess, urllib.request\n"
            "def f(url, ref):\n"
            "    subprocess.run(['git', 'fetch', 'origin', ref], check=True)\n"
            "    return urllib.request.urlopen(url, timeout=5).read()\n"
        )
    })
    report = engine.run_cycle(
        overridden,
        tmp_path / "state.json",
        get_diff=lambda _pr: ({"fl4write/probe.py"}, diff),
        only_pr=7,
    )
    assert report.reviewed == 1
    assert report.model_unavailable == 0
    assert report.model_parked == 0
    assert len(forge.comments) == 1
    assert "[MP2]" in forge.comments[0]
    assert "[MP4]" in forge.comments[0]


def test_route_max_diff_chars_truncates_and_marks_grounding(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg = cfg.model_copy(update={"model": cfg.model.model_copy(update={"max_diff_chars": 1000})})
    seen_prompts: list[str] = []

    def fake_sample(_pr, _routes, prompt: str, _mode: str, _slot: int) -> dict:
        seen_prompts.append(prompt)
        return {"findings": []}

    monkeypatch.setattr(analyzer, "_sample_findings_envelope", fake_sample)
    diff = _synth_diff({"fl4write/big.py": "\n".join(f"x_{i} = {i}" for i in range(400))})
    assert len(diff) > 1000
    assert len(diff) < analyzer.MAX_DIFF_CHARS
    pr = PullRequest(forge="forgejo", number=1, repo="KyaniteLabs/fl4write", title="big", head_sha="b" * 40)
    doc = analyzer._analyze_once(pr, {"fl4write/big.py"}, diff, cfg)
    assert doc.digest["_diff_truncated"] == 1
    assert "showing first 1000 of" in seen_prompts[0]


def test_context_overflow_http_400_falls_back_to_next_route(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    fb = cfg.model.model_copy(update={"endpoint": "http://127.0.0.1:8909/v1/chat/completions", "model": "big-ctx"})
    calls: list[str] = []

    def fake_urlopen(req: urllib.request.Request, timeout: float = 30):
        calls.append(req.full_url)
        if "8908" in req.full_url:
            raise urllib.error.HTTPError(
                req.full_url,
                400,
                "Bad Request",
                {},  # type: ignore[arg-type]
                io.BytesIO(b'{"error":"request exceeds exceed_context_size limit"}'),
            )

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self, _n: int = -1) -> bytes:
                return json.dumps({
                    "choices": [{"message": {"content": '{"findings": []}'}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                }).encode("utf-8")

        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    pr = PullRequest(forge="forgejo", number=2, repo="KyaniteLabs/fl4write", title="ovf", head_sha="c" * 40)
    out = analyzer._sample_findings_envelope(pr, [cfg.model, fb], "prompt", "pr", 0)
    assert out == {"findings": []}
    assert len(calls) == 2
    assert "8908" in calls[0] and "8909" in calls[1]


def test_reliability_static_checks_boolean_optional(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ap = reliability._build_parser()
    assert ap.parse_args(["--config", "c.yaml"]).static_checks is None
    assert ap.parse_args(["--config", "c.yaml", "--static-checks"]).static_checks is True
    assert ap.parse_args(["--config", "c.yaml", "--no-static-checks"]).static_checks is False

    seen: list[bool] = []
    cfg = _make_config(tmp_path, static_checks=True)
    monkeypatch.setattr(reliability, "build_config", lambda *_a, **_kw: cfg)
    monkeypatch.setattr(
        reliability,
        "run_measurement",
        lambda c, **_kw: (
            seen.append(c.static_checks),
            {
                "route": {"model": "m", "endpoint": "e", "temperature": 0.0, "seed": None},
                "determinism": {"mean_agreement": 1.0, "min_agreement": 1.0, "total_runs": 2, "errors": 0, "per_case": {}},
                "recall": {"recall_any": 1.0, "recall_actionable": 1.0, "per_class": {}},
                "false_positives": {"noise_fp_rate": 0.0, "actionable_fp_rate": 0.0, "clean_cases": 0, "flagged_case_ids": []},
                "calibration": {"confidence_field_emitted": False, "labeling": "x", "table": {}},
                "confidence_calibration": {},
                "call_budget": {"real_calls": 0, "failed_calls": 0, "cache_hits": 0, "cache_misses": 0},
                "records": {},
            },
        )[1],
    )
    assert reliability.main(["--config", "c.yaml", "--no-static-checks", "--out", str(tmp_path)]) == 0
    assert reliability.main(["--config", "c.yaml", "--out", str(tmp_path)]) == 0
    assert seen == [False, True]


def test_analyzer_gates_run1_fp_regressions(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    hyp_fp = Finding(
        rule_id="testing-quality",
        severity="Major",
        path="sync.py",
        line=1,
        message=(
            "sync_ref is new logic with no test in this diff. "
            "There is no assertion that a successful fetch returns a CompletedProcess, "
            "that a failing git invocation raises CalledProcessError."
        ),
    )
    real_fail = Finding(
        rule_id="testing-quality",
        severity="Major",
        path="sync.py",
        line=1,
        message="test_sync fails because git raises CalledProcessError on valid refs.",
    )
    spec_imp = Finding(
        rule_id="general",
        severity="Major",
        path="report.py",
        line=2,
        message=(
            "`from junit_parse import read_safe_xml_root` imports a module that does not appear "
            "anywhere in this diff. If `junit_parse` is not already present in the repo, this crashes."
        ),
    )
    del_imp = Finding(
        rule_id="general",
        severity="Major",
        path="report.py",
        line=2,
        message="Imports helper from deleted module legacy.py which was removed in this diff.",
    )
    findings = [hyp_fp, real_fail, spec_imp, del_imp]
    analyzer_gates.apply_severity_ceilings(findings, cfg, "pr", {}, "")
    assert hyp_fp.severity == "Minor"
    assert real_fail.severity == "Major"
    assert spec_imp.severity == "Minor"
    assert del_imp.severity == "Major"


def test_v3_hardened_corpus_static_recall_and_zero_clean_fp(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    for case in DEFECT_CASES_V3:
        hits = comorbidity.scan_diff(_synth_diff(case["files"]), cfg)
        assert hits, f"missed defect {case['id']}"
    for case in CLEAN_CASES_V3:
        hits = comorbidity.scan_diff(_synth_diff(case["files"]), cfg)
        assert hits == [], f"false positive on {case['id']}: {hits}"


def test_comorbidity_sarif_export_and_json_compat(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "bad.py").write_text("import xml.etree.ElementTree as ET\nET.fromstring(x)\n", encoding="utf-8")
    rc = comorbidity.main([str(tmp_path), "--format", "sarif", "--fail-on", "none"])
    assert rc == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 9
    assert sarif["runs"][0]["results"][0]["ruleId"] == "MP3"
    assert sarif["runs"][0]["results"][0]["level"] == "error"

    rc2 = comorbidity.main([str(tmp_path), "--json", "--fail-on", "none"])
    assert rc2 == 0
    data = json.loads(capsys.readouterr().out)
    assert data["total_findings"] >= 1


def test_fleet_config_audit_flags_identical_fallback_and_mp9(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "demo.fl4write.yaml"
    synth_ip = "100.64." + "9.9"
    bad_cfg.write_text(
        f"model:\n  model: m1\n  endpoint: http://{synth_ip}:8000/v1\n"
        f"fallback_model:\n  model: m1\n  endpoint: http://{synth_ip}:8000/v1\n"
        "fix:\n  enabled: false\n",
        encoding="utf-8",
    )
    local_cfg = tmp_path / "local.fl4write.yaml"
    local_cfg.write_text(
        "model:\n  model: m2\n  endpoint: http://127.0.0.1:8908/v1\n"
        "static_checks: true\n",
        encoding="utf-8",
    )
    mod = _load_fleet_audit_module()
    summary = mod.audit_fleet_configs(tmp_path)
    assert summary["total_configs"] == 2
    assert summary["identical_fallback"] == ["demo.fl4write.yaml"]
    assert summary["local_missing_diff_cap"] == ["local.fl4write.yaml"]
    assert summary["static_checks_enabled"] == 1
    assert [e["file"] for e in summary["mp9_leaks"]] == ["demo.fl4write.yaml"]
    assert mod.main([str(tmp_path), "--fail-on-leak"]) == 1
    assert isinstance(SimpleNamespace(ok=True), SimpleNamespace)
