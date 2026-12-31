"""Offline wiring tests for Stage 2: static PR gate, --pr targeting, and v3 reliability corpus."""

from __future__ import annotations

import json
from pathlib import Path

from fl4write import analyzer, cli, comorbidity, engine, gatekeeper, reliability
from fl4write.models import CycleReport, PullRequest
from test_fl4write import make_config


def _new_file_diff(path: str, content: str) -> str:
    lines = content.splitlines()
    body = "\n".join(f"+{ln}" for ln in lines)
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n"
        f"{body}\n"
    )


def test_scan_diff_filters_hunks_expands_whole_file_and_skips_tests() -> None:
    cfg = make_config(review={"security": "Flag injection and unsafe I/O."})
    full_src = (
        "import urllib.request\n\n"
        "def old_fetch(url):\n"
        "    return urllib.request.urlopen(url)\n\n"
        "def clean():\n"
        "    return 1\n"
    )
    hunk_diff = (
        "diff --git a/fl4write/net.py b/fl4write/net.py\n"
        "--- a/fl4write/net.py\n"
        "+++ b/fl4write/net.py\n"
        "@@ -6,1 +6,2 @@\n"
        " def clean():\n"
        "+    return 2\n"
    )
    narrow = comorbidity.scan_diff(hunk_diff, cfg, file_loader=lambda p: full_src, whole_file=False)
    assert narrow == []

    wide = comorbidity.scan_diff(hunk_diff, cfg, file_loader=lambda p: full_src, whole_file=True)
    assert len(wide) == 1
    assert wide[0].category == "Static"
    assert wide[0].rule_id == "security"
    assert "[MP2]" in wide[0].message

    test_diff = _new_file_diff("tests/test_sample.py", "import urllib.request\nurllib.request.urlopen('http://x')\n")
    assert comorbidity.scan_diff(test_diff, cfg, whole_file=True) == []


def test_review_pr_keeps_static_findings_past_gatekeeper_and_empty_llm(monkeypatch) -> None:
    cfg = make_config(
        review={"security": "Flag injection and unsafe I/O."},
        static_checks=True,
        comorbidity_sweep=True,
        gatekeeper=True,
        shadow=False,
    )
    probe_src = (
        "import subprocess\nimport urllib.request\n\n"
        "def bad(url, remote, ref):\n"
        "    urllib.request.urlopen(url)\n"
        "    subprocess.run(['git', 'fetch', remote, ref])\n"
    )
    diff = _new_file_diff("fl4write/probe.py", probe_src)
    pr = PullRequest(forge="forgejo", number=99, repo=cfg.repo, title="probe", head_sha="a" * 40)
    posted: list[str] = []

    class _FakeForge:
        name = "forgejo"
        bot_login = "fl4write"

        def get_file(self, repo: str, path: str, ref: str) -> str:
            return probe_src

        def get_persistent_comment(self, repo: str, number: int):
            return None

        def create_comment(self, repo: str, number: int, body: str) -> int:
            posted.append(body)
            return 101

    monkeypatch.setattr(analyzer, "_call_model", lambda *a, **k: json.dumps({"findings": []}))
    monkeypatch.setattr(gatekeeper, "filter_findings", lambda findings, config: ([], len(findings), False))
    st: dict = {"prs": {}}
    report = CycleReport(repo=cfg.repo)
    engine._review_pr(
        pr, cfg, _FakeForge(), lambda _pr: ({"fl4write/probe.py"}, diff), None, st, report, run_fixes=False
    )
    assert len(posted) == 1
    assert "[MP2]" in posted[0] and "[MP4]" in posted[0]


def test_reliability_v3_corpus_llm_only_vs_hybrid(monkeypatch, tmp_path: Path) -> None:
    cfg = make_config(review={"security": "Flag injection and unsafe I/O."}, signature_vote_n=1)
    monkeypatch.setattr(analyzer, "_call_model", lambda *a, **k: json.dumps({"findings": []}))

    r_llm = reliability.run_measurement(cfg, runs=2, cache_dir=tmp_path / "cache", corpus_name="v3")
    assert r_llm["corpus"] == "v3"
    assert r_llm["static_checks"] is False
    assert r_llm["recall"]["recall_actionable"] == 0.0

    cfg_hyb = cfg.model_copy(update={"static_checks": True})
    r_hyb = reliability.run_measurement(cfg_hyb, runs=2, cache_dir=tmp_path / "cache", corpus_name="v3")
    assert r_hyb["corpus"] == "v3"
    assert r_hyb["static_checks"] is True
    assert r_hyb["recall"]["recall_actionable"] == 1.0
    assert r_hyb["false_positives"]["actionable_fp_rate"] == 0.0


def test_cli_parse_argv_supports_pr_flag_and_rejects_bad_values() -> None:
    assert cli._parse_argv(["cli", "cfg.yaml", "--live", "--pr", "42"]) == ("cfg.yaml", True, False, False, False, 42)
    assert cli._parse_argv(["cli", "cfg.yaml", "--pr=7"]) == ("cfg.yaml", False, False, False, False, 7)
    assert cli._parse_argv(["cli", "cfg.yaml", "--pr", "abc"]) is None
    assert cli._parse_argv(["cli", "cfg.yaml", "--pr", "0"]) is None
    assert cli._parse_argv(["cli", "cfg.yaml", "--pr", "1", "--pr=2"]) is None
    assert cli._unknown_flags(["cli", "cfg.yaml", "--pr", "42", "--live"]) == []


def test_run_cycle_only_pr_skips_other_prs_and_pruning(monkeypatch, tmp_path: Path) -> None:
    cfg = make_config(shadow=False, static_checks=False, post_merge={"enabled": True})
    prs = [
        PullRequest(forge="forgejo", number=1, repo=cfg.repo, title="one", head_sha="1" * 40),
        PullRequest(forge="forgejo", number=2, repo=cfg.repo, title="two", head_sha="2" * 40),
    ]
    reviewed: list[int] = []

    class _FakePrimary:
        name = "forgejo"
        bot_login = "fl4write"

        def list_open_prs(self, repo: str):
            return list(prs)

        def get_persistent_comment(self, repo: str, number: int):
            return None

        def create_comment(self, repo: str, number: int, body: str) -> int:
            reviewed.append(number)
            return 50

    monkeypatch.setattr(engine, "_bind_adapters", lambda _cfg: (_FakePrimary(), []))
    monkeypatch.setattr(analyzer, "_call_model", lambda *a, **k: json.dumps({"findings": []}))
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"version": 1, "prs": {"99": {"last_reviewed_sha": "9" * 40}}}))
    report = engine.run_cycle(
        cfg, state_path, get_diff=lambda pr: ({"a.py"}, _new_file_diff("a.py", "x = 1\n")), only_pr=2
    )
    assert report.scanned == 1
    assert reviewed == [2]
    saved = json.loads(state_path.read_text())
    assert "99" in saved["prs"], "targeted --pr run must never prune existing PR records"
