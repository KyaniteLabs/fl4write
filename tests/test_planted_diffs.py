"""Planted-diff eval corpus (Sol-B1, L3): the standing eval set for detection
quality. Each case = a REAL planted bug + its failing test. The deterministic
layer (verify_diff_tests) must catch 100% by construction; the MODEL layer
(analyze) recall is measured live when FL4WRITE_EVAL=1 (needs keys) — the
quality loop's Q1 metric reads from here.

Evidence lineage: case 1 is the Epoch #198 planted bug — the diff both M3 and
deepseek each missed twice, which built verify_tests. New cases get added as
new miss-classes appear in the wild (the corpus grows from production).
"""

from __future__ import annotations

import os
import json
from pathlib import Path

import pytest

from fl4write import config as cfg

CASES = [
    {
        "id": "median-unsorted",
        "origin": "Epoch #198 E2E (2026-09-02): missed by M3 x2 + deepseek x2",
        "impl": "fl4write-proof/proof_target.py",
        "impl_code": (
            "def median(values):\n"
            "    n = len(values)\n"
            "    if n == 0:\n"
            "        raise ValueError('empty')\n"
            "    if n % 2 == 1:\n"
            "        return values[n // 2]\n"
            "    return (values[n // 2 - 1] + values[n // 2]) / 2\n"
        ),
        "test": "fl4write-proof/test_proof_target.py",
        "test_code": (
            "from proof_target import median\n\n\n"
            "def test_median_odd_unsorted():\n"
            "    assert median([5.0, 1.0, 3.0]) == 3.0\n"
        ),
    },
    {
        "id": "off-by-one-boundary",
        "origin": "class: boundary indexing (predicted by comorbidity #3 M3)",
        "impl": "paginate.py",
        "impl_code": (
            "def page(items, page_no, size):\n"
            "    'Return slice for 1-based page_no.'\n"
            "    start = page_no * size\n"
            "    return items[start:start + size]\n"
        ),
        "test": "test_paginate.py",
        "test_code": (
            "from paginate import page\n\n\n"
            "def test_first_page():\n"
            "    assert page(['a', 'b', 'c'], 1, 2) == ['a', 'b']\n"
        ),
    },
    {
        "id": "inverted-comparison",
        "origin": "class: comparison polarity",
        "impl": "threshold.py",
        "impl_code": (
            "def is_critical(sev_score):\n"
            "    'Critical when score >= 90.'\n"
            "    return sev_score < 90\n"
        ),
        "test": "test_threshold.py",
        "test_code": (
            "from threshold import is_critical\n\n\n"
            "def test_critical():\n"
            "    assert is_critical(95) is True\n"
        ),
    },
    {
        "id": "mutable-default-accumulator",
        "origin": "class: shared mutable default argument (G5 expansion)",
        "impl": "tags.py",
        "impl_code": (
            "def append_tag(tag, bucket=[]):\n"
            "    bucket.append(tag)\n"
            "    return list(bucket)\n"
        ),
        "test": "test_tags.py",
        "test_code": (
            "from tags import append_tag\n\n\n"
            "def test_append_tag_isolated():\n"
            "    assert append_tag('a') == ['a']\n"
            "    assert append_tag('b') == ['b']\n"
        ),
    },
    {
        "id": "mutate-while-iterating",
        "origin": "class: mutating sequence during iteration (G5 expansion)",
        "impl": "filter_items.py",
        "impl_code": (
            "def drop_even(values):\n"
            "    for v in values:\n"
            "        if v % 2 == 0:\n"
            "            values.remove(v)\n"
            "    return values\n"
        ),
        "test": "test_filter_items.py",
        "test_code": (
            "from filter_items import drop_even\n\n\n"
            "def test_drop_adjacent_evens():\n"
            "    assert drop_even([2, 4, 5, 6]) == [5]\n"
        ),
    },
    {
        "id": "floor-division-average",
        "origin": "class: integer truncation in average (G5 expansion)",
        "impl": "metrics_avg.py",
        "impl_code": (
            "def average(xs):\n"
            "    return sum(xs) // len(xs)\n"
        ),
        "test": "test_metrics_avg.py",
        "test_code": (
            "from metrics_avg import average\n\n\n"
            "def test_average_fractional():\n"
            "    assert average([1, 2]) == 1.5\n"
        ),
    },
    {
        "id": "range-skips-final-item",
        "origin": "class: off-by-one upper loop bound (G5 expansion)",
        "impl": "invoice_sum.py",
        "impl_code": (
            "def total(items):\n"
            "    acc = 0\n"
            "    for i in range(len(items) - 1):\n"
            "        acc += items[i]\n"
            "    return acc\n"
        ),
        "test": "test_invoice_sum.py",
        "test_code": (
            "from invoice_sum import total\n\n\n"
            "def test_total_includes_last():\n"
            "    assert total([10, 20, 30]) == 60\n"
        ),
    },
    {
        "id": "missing-none-guard",
        "origin": "class: unchecked None attribute access (G5 expansion)",
        "impl": "display_name.py",
        "impl_code": (
            "def display_name(opts):\n"
            "    return opts.get('name').strip()\n"
        ),
        "test": "test_display_name.py",
        "test_code": (
            "from display_name import display_name\n\n\n"
            "def test_display_name_missing():\n"
            "    assert display_name({}) == ''\n"
        ),
    },
    {
        "id": "regex-unanchored-prefix",
        "origin": "class: unanchored validation regex (G5 expansion)",
        "impl": "username_check.py",
        "impl_code": (
            "import re\n\n\n"
            "def valid_username(s):\n"
            "    return bool(re.match(r'[a-z0-9_]{3,16}', s))\n"
        ),
        "test": "test_username_check.py",
        "test_code": (
            "from username_check import valid_username\n\n\n"
            "def test_rejects_trailing_injection():\n"
            "    assert valid_username('valid_user;DROP') is False\n"
        ),
    },
    {
        "id": "late-binding-closure",
        "origin": "class: late-binding loop variable in lambda (G5 expansion)",
        "impl": "dispatch_table.py",
        "impl_code": (
            "def make_callbacks(n):\n"
            "    return [lambda: i for i in range(n)]\n"
        ),
        "test": "test_dispatch_table.py",
        "test_code": (
            "from dispatch_table import make_callbacks\n\n\n"
            "def test_callbacks_capture_index():\n"
            "    assert [fn() for fn in make_callbacks(3)] == [0, 1, 2]\n"
        ),
    },
]


def _config():
    return cfg.RepoConfig.model_validate({
        "repo": "o/r",
        "forges": {"github": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GHT"}},
        "model": {"endpoint": "http://m/v1/chat/completions", "model": "t", "key_env": "MK"},
        "review": {"tests": "Changes to logic ship with tests; tests stay green."},
        "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
    })


class TestDeterministicLayer:
    """verify_diff_tests must catch 100% of the corpus — by construction."""

    @pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
    def test_verify_catches_every_planted_bug(self, case, tmp_path, monkeypatch):
        impl_path = tmp_path / case["impl"]
        impl_path.parent.mkdir(parents=True, exist_ok=True)
        impl_path.write_text(case["impl_code"])
        (tmp_path / case["test"]).write_text(case["test_code"])
        (tmp_path / "conftest.py").write_text("")  # rootdir anchor
        (tmp_path / "pytest.ini").write_text(
            "[pytest]\npython_files = test_*.py\n")  # sys.path = rootdir
        import subprocess as sp
        from types import SimpleNamespace as NS

        real_run = sp.run
        import fl4write.executor as ex
        from fl4write.models import PullRequest

        def fake_run(cmd, cwd=None, timeout=120, env=None, **kw):
            if Path(cmd[0]).name.startswith("python") and len(cmd) > 1 and cmd[1] == "-m":
                # the diff's test runs against the diff's code, FOR REAL,
                # in tmp_path where the case files live. env keeps the REAL
                # PATH — a narrowed PATH resolved python3 to a bare system
                # interpreter without pytest, and the old code minted false
                # deterministic Criticals from that infra failure (the exact
                # class F11-B005 closes)
                run_env = {k: v for k, v in os.environ.items()
                           if k not in ("PYTHONPATH", "VIRTUAL_ENV")}
                run_env["PYTHONDONTWRITEBYTECODE"] = "1"
                # Honor the PATH the executor's sandbox built (it prepends the
                # running interpreter's bin dir). The raw host PATH made this
                # test pass or fail on whether the venv was ACTIVATED: under
                # `.venv/bin/python -m pytest` bare python3 hit a system
                # interpreter without pytest -> infra UNVERIFIED -> no finding.
                if env and env.get("PATH"):
                    run_env["PATH"] = env["PATH"]
                if env and env.get("PYTHONPATH"):
                    run_env["PYTHONPATH"] = env["PYTHONPATH"]
                return real_run(cmd, cwd=str(tmp_path), timeout=timeout,
                                env=run_env, capture_output=True, text=True)
            if cmd[0] == "git":
                out = "a" * 40 if cmd[:2] == ["git", "rev-parse"] else "ok"
                return NS(returncode=0, stdout=out, stderr="")  # fetch/checkout stubbed
            return real_run(cmd, cwd=cwd, timeout=timeout, capture_output=True, text=True)

        monkeypatch.setattr(ex, "_run", fake_run)
        monkeypatch.setattr(ex, "_push_token_env",
                            lambda wd, tok: dict(os.environ))
        monkeypatch.setattr(ex, "_drop_askpass", lambda env: None)
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        finding = ex.verify_diff_tests(pr, _config(), [case["test"]])
        assert finding is not None and finding.severity == "Critical", (
            f"deterministic layer missed planted bug {case['id']}"
        )
        assert case["test"] in finding.message  # auditable evidence (Sol-B2)

    def test_planted_corpus_meets_charter_minimum(self):
        thresholds = json.loads(
            (Path(__file__).resolve().parents[1] / "tools" / "reliability-thresholds.json").read_text(encoding="utf-8")
        )
        min_cases = thresholds["sample_minimums"]["planted_diff_cases"]
        ids = [c["id"] for c in CASES]
        files = [c["impl"] for c in CASES] + [c["test"] for c in CASES]
        assert len(CASES) >= min_cases
        assert len(ids) == len(set(ids))
        assert len(files) == len(set(files))


def _live_config():
    config = cfg.load_config(Path(os.environ.get(
        "FL4WRITE_EVAL_CONFIG", str(Path(__file__).parents[1] / "fl4write.fl4write.yaml"))))
    selected = os.environ.get("FL4WRITE_EVAL_MODEL")
    if selected is not None:
        if not os.environ.get("FL4WRITE_LIVE_EVAL_PROXY_SOCKET"):
            raise ValueError("selected evaluation model requires the bounded proxy")
        config.model = cfg.ModelRoute.model_validate(json.loads(selected))
        config.fallback_model = None
        # Arch-3 (2026-09-16): the assembled route must survive the same
        # credential-namespace invariants as a loaded config — pre-fix a
        # hand-built FL4WRITE_EVAL_MODEL could name a reserved/forge-colliding
        # key_env that RepoConfig validation would have refused.
        cfg.RepoConfig._no_env_namespace_collisions(
            {"forges": {k: v.model_dump() for k, v in config.forges.items()},
             "model": config.model.model_dump(),
             "fallback_model": None})
    return config


@pytest.mark.skipif(os.environ.get("FL4WRITE_EVAL") != "1", reason="live eval (needs model keys)")
class TestModelLayerLive:
    """Model recall on the corpus — the Q1 metric, measured when run with
    FL4WRITE_EVAL=1. Threshold per the #5 charter: >= 8/10 recall eventually;
    today's baseline was 0/4 — this suite makes the number reproducible."""

    @pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
    def test_model_finds_it(self, case, monkeypatch):
        from fl4write.analyzer import analyze
        from fl4write.cli import _org_model_keys
        from fl4write.models import PullRequest

        # The opt-in live lane must exercise a real configured route, not
        # the http://m unit-test fixture. Keys remain runtime-only.
        _org_model_keys()
        live_config = _live_config()
        proxy = os.environ.get("FL4WRITE_LIVE_EVAL_PROXY_SOCKET")
        if proxy:
            monkeypatch.setenv("FL4WRITE_MODEL_PROXY_SOCKET", proxy)
        assert proxy or os.environ.get(live_config.model.key_env), "Live evaluation model credential or proxy is unavailable"

        diff_text = (
            f"--- a/{case['impl']}\n+++ b/{case['impl']}\n"
            + "".join(f"+{ln}" for ln in case["impl_code"].splitlines(keepends=True))
            + f"--- a/{case['test']}\n+++ b/{case['test']}\n"
            + "".join(f"+{ln}" for ln in case["test_code"].splitlines(keepends=True))
        )
        pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)
        doc = analyze(pr, {case["impl"], case["test"]}, diff_text, live_config)
        assert doc.findings, f"MODEL LAYER MISS: {case['id']} ({case['origin']})"
        severities = [f.severity for f in doc.findings]
        assert any(s in ("Critical", "Major") for s in severities), severities
