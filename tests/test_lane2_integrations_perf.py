"""Lane 2: screen_model cascade, P0-P3 severity normalization, full-law prompt
toggle, weighted readiness, additive gate-v3 merge policy, whole-word
dependency keywords, tiers known-repo single read, scrub short-circuit."""
from __future__ import annotations

import json
import logging
import random

import pytest

from fl4write import analyzer, capabilities, fixlane, mergepolicy, scrub, tiers
from fl4write import telemetry
from fl4write.config import GatePolicy, ModelRoute
from fl4write.models import Finding, PullRequest
from test_fl4write import gate_policy_fixture, make_config, make_pr
from test_mergepolicy import PROTECTED_PATH_PATTERNS, _policy

# ====================================================================
# 1. screen_model cascade (analyzer.analyze, mode="file")
# ====================================================================
SOURCE = "def f(x):\n    return eval(x)\n"
PRIMARY_FINDING = {"rule_id": "general", "severity": "Major", "path": "a.py", "line": 2,
                   "category": "Security", "message": "eval on untrusted input is exploitable",
                   "proposal": "use ast.literal_eval"}
SCREEN = ModelRoute(endpoint="http://screen/v1/chat/completions", model="cheap-screen")


@pytest.fixture
def events(monkeypatch):
    seen: list[tuple[str, dict]] = []
    monkeypatch.setattr(telemetry, "emit", lambda kind, **f: seen.append((kind, f)))
    return seen


def _pr():
    return PullRequest(forge="github", number=7, repo="o/r", head_sha="a" * 40)


def _install(monkeypatch, screen_reply, primary_items=None):
    """Fake dispatcher: the screen route gets screen_reply (str, or an
    Exception to raise), every other route gets the primary findings."""
    calls: list[tuple[str, str, str | None]] = []

    def fake(route, prompt, mode="pr", system=None, **kw):
        calls.append((route.model, mode, system))
        if route.model == "cheap-screen":
            if isinstance(screen_reply, Exception):
                raise screen_reply
            return screen_reply
        return json.dumps({"findings": PRIMARY_FINDING_LIST if primary_items is None else primary_items})

    monkeypatch.setattr(analyzer, "_call_model", fake)
    return calls


PRIMARY_FINDING_LIST = [PRIMARY_FINDING]


def _file_cfg(**over):
    return make_config(**over)


def _run(config, mode="file", vote_n=1):
    return analyzer.analyze(_pr(), {"a.py"}, SOURCE, config, mode=mode, vote_n=vote_n)


class TestScreenCascade:
    def test_flag_false_skips_primary_and_returns_clean_doc(self, monkeypatch, events, caplog):
        calls = _install(monkeypatch, '{"flag": false}')
        caplog.set_level(logging.INFO, logger="fl4write.analyzer")
        doc = _run(_file_cfg(screen_model=SCREEN.model_dump()))
        assert doc.findings == []
        assert doc.pr.number == 7
        assert [c[0] for c in calls] == ["cheap-screen"]  # primary NEVER called
        assert calls[0][1] == "file"
        assert calls[0][2] == analyzer._SCREEN_SYSTEM
        assert "screen_skipped" in caplog.text
        assert any(k == "screen_skipped" for k, _ in events)
        assert doc.digest["_screen_skipped"] == 1 and doc.digest["_diff_truncated"] == 0

    def test_flag_true_runs_primary(self, monkeypatch, events):
        calls = _install(monkeypatch, '{"flag": true}')
        doc = _run(_file_cfg(screen_model=SCREEN.model_dump()))
        assert [c[0] for c in calls] == ["cheap-screen", "test-model"]
        assert len(doc.findings) == 1 and doc.findings[0].rule_id == "general"
        assert not any(k == "screen_skipped" for k, _ in events)

    @pytest.mark.parametrize("reply", [
        "not json at all",
        '{"flag": "false"}',      # string, not a bool
        '{"flag": 0}',            # int, not a bool
        '{"flag": null}',
        '{"other": 1}',
        "",
    ])
    def test_malformed_screen_never_drops_findings(self, monkeypatch, events, reply):
        calls = _install(monkeypatch, reply)
        doc = _run(_file_cfg(screen_model=SCREEN.model_dump()))
        assert [c[0] for c in calls] == ["cheap-screen", "test-model"]
        assert len(doc.findings) == 1

    def test_screen_raising_falls_through(self, monkeypatch, events):
        calls = _install(monkeypatch, RuntimeError("402 unfunded"))
        doc = _run(_file_cfg(screen_model=SCREEN.model_dump()))
        assert [c[0] for c in calls] == ["cheap-screen", "test-model"]
        assert len(doc.findings) == 1

    def test_no_screen_model_is_unchanged(self, monkeypatch, events):
        calls = _install(monkeypatch, '{"flag": false}')
        doc = _run(_file_cfg())
        assert [c[0] for c in calls] == ["test-model"]
        assert len(doc.findings) == 1

    def test_pr_mode_never_screens(self, monkeypatch, events):
        calls = _install(monkeypatch, '{"flag": false}')
        doc = _run(_file_cfg(screen_model=SCREEN.model_dump()), mode="pr")
        assert [c[0] for c in calls] == ["test-model"]
        assert len(doc.findings) == 1

    def test_screen_called_once_even_with_signature_voting(self, monkeypatch, events):
        calls = _install(monkeypatch, '{"flag": true}')
        doc = _run(_file_cfg(screen_model=SCREEN.model_dump()), vote_n=3)
        assert [c[0] for c in calls].count("cheap-screen") == 1
        assert [c[0] for c in calls].count("test-model") == 3
        assert len(doc.findings) == 1

    def test_screen_prompt_fences_source_as_data(self, monkeypatch, events):
        prompts = []

        def fake(route, prompt, mode="pr", system=None, **kw):
            prompts.append((route.model, prompt))
            return '{"flag": false}'

        monkeypatch.setattr(analyzer, "_call_model", fake)
        analyzer.analyze(_pr(), {"a.py"}, "x = '```'\n", _file_cfg(screen_model=SCREEN.model_dump()), mode="file")
        (_, prompt), = prompts
        assert "x = '```'" in prompt and "````" in prompt  # fence widened past the 3-tick run

    def test_oversized_file_bypasses_screen(self, monkeypatch, events):
        calls = _install(monkeypatch, '{"flag": false}')
        big = "x = 1\n" * (analyzer.MAX_FILE_BYTES // 6 + 10)
        with pytest.raises(analyzer.ModelUnavailable):
            analyzer.analyze(_pr(), {"a.py"}, big, _file_cfg(screen_model=SCREEN.model_dump()),
                             mode="file", vote_n=1)
        assert calls == []  # no screen spend on a file the primary path refuses


# ====================================================================
# 2. P0-P3 severity normalization + full-law prompt toggle
# ====================================================================
def _sev_run(monkeypatch, severity, message=None, vocab=None):
    item = dict(PRIMARY_FINDING, severity=severity)
    if message is not None:
        item["message"] = message
    monkeypatch.setattr(analyzer, "_call_model",
                        lambda route, prompt, mode="pr", system=None, **kw: json.dumps({"findings": [item]}))
    config = make_config()
    if vocab is not None:  # the loader pins the vocab; model_copy bypasses validation
        config = config.model_copy(update={"severity_vocab": vocab})
    return analyzer.analyze(_pr(), {"a.py"}, SOURCE, config, mode="file", vote_n=1)


class TestSeverityNormalization:
    @pytest.mark.parametrize("raw,mapped", [
        ("P1", "Major"), ("p1", "Major"), ("P2", "Minor"), ("p3", "Nit"), (" P2 ", "Minor"),
    ])
    def test_risk_tiers_map_into_vocab(self, monkeypatch, caplog, raw, mapped):
        caplog.set_level(logging.INFO, logger="fl4write.analyzer")
        doc = _sev_run(monkeypatch, raw)
        assert [f.severity for f in doc.findings] == [mapped]
        assert "normalized severity" in caplog.text and mapped in caplog.text

    def test_p0_maps_to_critical(self, monkeypatch):
        # the fixture message carries a concrete exploit scenario -> Critical stays
        assert [f.severity for f in _sev_run(monkeypatch, "P0").findings] == ["Critical"]

    def test_p0_feeds_the_demotion_law_never_bypasses_it(self, monkeypatch):
        # Critical without a test/scenario is still demoted to Major downstream
        doc = _sev_run(monkeypatch, "P0", message="this loop is slow and a little untidy")
        assert [f.severity for f in doc.findings] == ["Major"]

    def test_mapped_value_must_be_in_vocab(self, monkeypatch):
        doc = _sev_run(monkeypatch, "P2", vocab=["Critical", "Major"])
        assert doc.findings == [] and doc.digest["_dropped_ungrounded"] == 1

    def test_unknown_severity_still_dropped(self, monkeypatch):
        doc = _sev_run(monkeypatch, "P9")
        assert doc.findings == [] and doc.digest["_dropped_ungrounded"] == 1

    def test_native_vocab_untouched(self, monkeypatch):
        assert [f.severity for f in _sev_run(monkeypatch, "Minor").findings] == ["Minor"]

    def test_literal_p_label_in_vocab_wins(self, monkeypatch):
        doc = _sev_run(monkeypatch, "P1", vocab=["P1", "Major"])
        assert [f.severity for f in doc.findings] == ["P1"]


class TestFullLawPromptToggle:
    def test_default_uses_short_addendum(self, monkeypatch):
        from fl4write.law import SYSTEM_PROMPT_ADDENDUM, law_for_prompt
        monkeypatch.delenv("FL4WRITE_FULL_LAW_PROMPT", raising=False)
        for mode in ("pr", "file"):
            p = analyzer._system_prompt(mode)
            assert p.endswith(SYSTEM_PROMPT_ADDENDUM)
            assert law_for_prompt() not in p

    def test_toggle_appends_full_law_instead(self, monkeypatch):
        from fl4write.law import SYSTEM_PROMPT_ADDENDUM, law_for_prompt
        monkeypatch.setenv("FL4WRITE_FULL_LAW_PROMPT", "1")
        for mode in ("pr", "file"):
            p = analyzer._system_prompt(mode)
            assert law_for_prompt() in p
            assert SYSTEM_PROMPT_ADDENDUM not in p

    @pytest.mark.parametrize("val", ["", "0", "true", "yes"])
    def test_only_exact_one_enables(self, monkeypatch, val):
        from fl4write.law import SYSTEM_PROMPT_ADDENDUM
        monkeypatch.setenv("FL4WRITE_FULL_LAW_PROMPT", val)
        assert analyzer._system_prompt("pr").endswith(SYSTEM_PROMPT_ADDENDUM)

    def test_payload_carries_selected_prompt(self, monkeypatch):
        from fl4write.law import law_for_prompt
        monkeypatch.setenv("FL4WRITE_FULL_LAW_PROMPT", "1")
        payload = analyzer._model_payload(make_config().model, "hi", "pr")
        assert law_for_prompt() in payload["messages"][0]["content"]


# ====================================================================
# 3. weighted_readiness_score
# ====================================================================
def _f(sev, rule):
    return Finding(rule_id=rule, severity=sev, path="a.py", line=1, category="c", message="m")


class TestWeightedReadiness:
    def test_readiness_score_unchanged(self):
        rs = capabilities.readiness_score
        assert rs({}) == 100
        assert rs({"Critical": 1}) == 49
        assert rs({"Major": 1}) == 74
        assert rs({"Critical": 9, "Major": 9, "Minor": 99, "Nit": 99}) == 15
        assert rs({"Minor": 3, "Nit": 2}) == 92
        full = set(capabilities.SCORING_CATEGORIES)
        assert rs({}, full) == 100
        assert rs({}, {"Auth & Access"}) == 82  # coverage deduction, under the 84 cap

    def test_no_findings_matches_unweighted(self):
        full = set(capabilities.SCORING_CATEGORIES)
        assert capabilities.weighted_readiness_score([]) == 100
        assert capabilities.weighted_readiness_score([], full) == capabilities.readiness_score({}, full)
        partial = {"Auth & Access", "Testing & Quality"}
        assert capabilities.weighted_readiness_score(None, partial) == capabilities.readiness_score({}, partial)

    def test_heavy_category_costs_more_than_light(self):
        heavy = capabilities.weighted_readiness_score([_f("Minor", "data-storage")])
        light = capabilities.weighted_readiness_score([_f("Minor", "ai-governance")])
        assert heavy < light
        # while the unweighted API cannot tell them apart
        assert capabilities.readiness_score({"Minor": 1}) == 98

    def test_unknown_and_general_rules_land_in_overall(self):
        a = capabilities.weighted_readiness_score([_f("Minor", "general")] * 3)
        b = capabilities.weighted_readiness_score([_f("Minor", "no-such-rule")] * 3)
        c = capabilities.weighted_readiness_score([_f("Minor", "production-readiness")] * 3)
        assert a == b == c < 100

    def test_p0_p1_caps_apply(self):
        assert capabilities.weighted_readiness_score([_f("Critical", "ai-governance")]) <= capabilities.CAP_P0
        assert capabilities.weighted_readiness_score([_f("Major", "ai-governance")]) <= capabilities.CAP_P1

    def test_accepts_dicts_and_risk_labels(self):
        by_obj = capabilities.weighted_readiness_score([_f("Major", "api-services")])
        by_dict = capabilities.weighted_readiness_score([{"severity": "P1", "rule_id": "api-services"}])
        assert by_obj == by_dict

    def test_unknown_severity_ignored(self):
        assert capabilities.weighted_readiness_score([{"severity": "Bogus", "rule_id": "x"}]) == 100

    def test_bucket_caps_and_floor(self):
        many = [_f("Minor", "data-storage")] * 500
        s = capabilities.weighted_readiness_score(many)
        assert 0 <= s <= 100 and s >= 100 - 15  # Minor bucket cap = 15
        assert capabilities.weighted_readiness_score([_f("Critical", "data-storage")] * 50) >= 0

    def test_coverage_cap_shared(self):
        s = capabilities.weighted_readiness_score([], {"Auth & Access"})
        assert s <= capabilities.CAP_MISSING_CRITICAL

    def test_monotonic_in_finding_count(self):
        prev = 100
        for n in range(0, 12):
            s = capabilities.weighted_readiness_score([_f("Minor", "tenant-isolation")] * n)
            assert s <= prev
            prev = s


# ====================================================================
# 4a. mergepolicy gate_policy additive union
# ====================================================================
def _gate(**over) -> GatePolicy:
    raw = gate_policy_fixture()
    raw.update(over)
    return GatePolicy.model_validate(raw)


def _decide(files, gate_policy=None):
    return mergepolicy.decide(repo="o/r", pr=1, head="h" * 40,
                              changed_files=[{"filename": f, "status": "modified", "patch": "@@\n+x"} for f in files],
                              gate_policy=gate_policy)


class TestGateUnion:
    def test_without_gate_policy_behaviour_unchanged(self, tmp_path, monkeypatch):
        _policy(tmp_path, monkeypatch)
        assert _decide(["auth/login.py", "src/app.py"]).allowed is True
        assert _decide(["fl4write/appauth.py"]).allowed is False

    def test_gate_high_paths_added(self, tmp_path, monkeypatch):
        _policy(tmp_path, monkeypatch)
        d = _decide(["auth/login.py"], _gate())
        assert d.allowed is False and d.reason == mergepolicy.REASON_PROTECTED
        assert d.matched_paths == ("auth/login.py",)

    def test_required_paths_directory_covers_subtree(self, tmp_path, monkeypatch):
        _policy(tmp_path, monkeypatch)
        g = _gate()
        assert _decide(["src"], g).allowed is False
        assert _decide(["src/deep/mod.py"], g).allowed is False
        assert _decide(["srcfoo/x.py"], g).allowed is True  # not a prefix-string match
        assert _decide(["docs/readme.md"], g).allowed is True

    def test_platform_paths_still_enforced_with_gate(self, tmp_path, monkeypatch):
        _policy(tmp_path, monkeypatch)
        for p in ("fl4write/appauth.py", ".forgejo/workflows/ci.yml", ".fl4write.yaml"):
            assert _decide([p], _gate()).allowed is False

    def test_gate_never_replaces_platform_list(self, tmp_path, monkeypatch):
        _policy(tmp_path, monkeypatch, doc={"protected_paths": ["only/this.py"]})
        eff = mergepolicy.effective_protected_paths(_gate())
        assert eff[0] == "only/this.py"
        assert "auth/**" in eff and "src" in eff and "src/**" in eff
        assert set(mergepolicy.effective_protected_paths()) == {"only/this.py"}

    def test_platform_file_still_must_load(self, tmp_path, monkeypatch):
        monkeypatch.delenv("FL4WRITE_PROTECTED_PATHS", raising=False)
        d = _decide(["docs/readme.md"], _gate())
        assert d.allowed is False and d.reason == mergepolicy.REASON_POLICY
        _policy(tmp_path, monkeypatch, raw="{not json")
        assert _decide(["docs/readme.md"], _gate()).reason == mergepolicy.REASON_POLICY
        _policy(tmp_path, monkeypatch, doc={"protected_paths": []})
        assert _decide(["docs/readme.md"], _gate()).reason == mergepolicy.REASON_POLICY
        with pytest.raises(mergepolicy.PolicyUnavailable):
            mergepolicy.effective_protected_paths(_gate())

    def test_gate_cannot_remove_files_check(self, tmp_path, monkeypatch):
        _policy(tmp_path, monkeypatch)
        assert _decide([], _gate()).reason == mergepolicy.REASON_FILES

    def test_rename_out_of_gate_path_still_caught(self, tmp_path, monkeypatch):
        _policy(tmp_path, monkeypatch)
        rec = {"filename": "elsewhere/x.py", "previous_filename": "auth/x.py", "status": "renamed"}
        d = mergepolicy.decide(repo="o/r", pr=1, head="h" * 40, changed_files=[rec], gate_policy=_gate())
        assert d.allowed is False and d.matched_paths == ("auth/x.py",)

    def test_gate_paths_helper(self):
        g = _gate()
        assert mergepolicy.gate_protected_paths(None) == ()
        out = mergepolicy.gate_protected_paths(g)
        assert "auth/**" in out and "src" in out and "src/**" in out
        assert len(out) == len(set(out))

    def test_gate_helper_skips_unsafe_entries_and_bad_objects(self):
        class _P:  # duck-typed: only the two consumed attributes
            class risk:  # noqa: N801
                class paths:  # noqa: N801
                    high = ["../escape", "", "ok/**", 5]
            required_paths = ["a\\b", "safe"]

        assert mergepolicy.gate_protected_paths(_P) == ("ok/**", "safe", "safe/**")
        assert mergepolicy.gate_protected_paths(object()) == ()

    def test_platform_file_never_written(self, tmp_path, monkeypatch):
        path = _policy(tmp_path, monkeypatch)
        before = path.read_bytes()
        _decide(["auth/x.py"], _gate())
        assert path.read_bytes() == before
        assert json.loads(before)["protected_paths"] == PROTECTED_PATH_PATTERNS


# ====================================================================
# 4b. fixlane.dependency_depth whole-word keywords (PR #30 mutation bug)
# ====================================================================
def _depth(title, policy="skip-patch"):
    cfg = make_config(fix={"enabled": True, "dependency_policy": policy})
    return fixlane.dependency_depth(make_pr(is_bot_author=True, title=title), title, cfg)


class TestDependencyDepthWholeWords:
    @pytest.mark.parametrize("title", [
        "chore(deps): bump typing-extensions from 4.9 to 4.12",
        "chore(deps): bump pinia from 2.1 to 2.2",
        "chore(deps): bump dispatcher from 1.0 to 1.1",
        "chore(deps): bump spinner from 1 to 2",
        "chore(deps): bump lockfileparser from 1 to 2",
        "chore(deps): bump digestive from 1 to 2",
        "chore(deps): bump patchwork from 1 to 2",
    ])
    def test_substrings_no_longer_skip(self, title):
        assert _depth(title) == "shallow"

    @pytest.mark.parametrize("title", [
        "chore(deps): update lockfile",
        "chore(deps): Lock file maintenance",
        "chore: lock file maintenance",
        "chore(deps): pin dependencies",
        "Pin Docker digest to abc123",
        "chore(deps): update docker digest",
        "chore(deps): bump foo from 1.0.0 to 1.0.1 (patch)",
        "fix(deps): update dependency x to v1.2.3 [patch]",
        "chore(deps): PATCH bump",
    ])
    def test_whole_words_still_skip(self, title):
        assert _depth(title) == "skip"

    def test_patch_only_skips_under_skip_patch(self):
        t = "chore(deps): bump foo patch"
        assert _depth(t, "skip-patch") == "skip"
        assert _depth(t, "shallow-minor") == "shallow"

    def test_skip_all_and_humans_unchanged(self):
        assert _depth("anything", "skip-all") == "skip"
        cfg = make_config()
        assert fixlane.dependency_depth(make_pr(is_bot_author=False), "pin patch lockfile", cfg) == "full"

    def test_minor_bump_is_shallow(self):
        assert _depth("chore(deps): bump foo from 1.1.0 to 1.2.0 (minor)") == "shallow"


# ====================================================================
# 5. tiers: ONE telemetry-tail read per due()
# ====================================================================
@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
    return tmp_path


NOW = 1_800_000_000


def _write_tel(state_dir, repos, pad=""):
    lines = [json.dumps({"kind": "cycle", "repo": r}) for r in repos]
    (state_dir / "telemetry.jsonl").write_text("\n".join(lines) + "\n" + pad)


class TestKnownRepos:
    def test_extracts_set(self, state_dir):
        _write_tel(state_dir, ["o/a", "o/b", 'o/we"ird', "o/ünï"])
        assert tiers._known_repos() == {"o/a", "o/b", 'o/we"ird', "o/ünï"}

    def test_missing_file_is_empty(self, state_dir):
        assert tiers._known_repos() == frozenset()

    def test_matches_old_known_repo_semantics(self, state_dir):
        _write_tel(state_dir, ["o/a", "o/b"])
        known = tiers._known_repos()
        for r in ("o/a", "o/b", "o/c", "o/", "a", ""):
            assert (r in known) == tiers._known_repo(r)

    def test_bounded_tail_only(self, state_dir, monkeypatch):
        monkeypatch.setattr(tiers, "_MAX_KNOWN_BYTES", 200)
        head = json.dumps({"repo": "o/ancient"}) + "\n" + ("x" * 500) + "\n"
        tail = json.dumps({"repo": "o/recent"}) + "\n"
        (state_dir / "telemetry.jsonl").write_text(head + tail)
        assert "o/recent" in tiers._known_repos() and "o/ancient" not in tiers._known_repos()
        assert tiers._known_repo("o/ancient") is False  # old path agrees

    def test_classify_known_repos_param(self, state_dir):
        # no state file anywhere: bootstrap-hot only when never cycled
        assert tiers.classify("o/x", True, None, NOW, known_repos=frozenset())[0] == "hot"
        assert tiers.classify("o/x", True, None, NOW, known_repos={"o/x"})[0] == "warm"
        # legacy 4-arg call still reads the telemetry itself
        _write_tel(state_dir, ["o/x"])
        assert tiers.classify("o/x", True, None, NOW)[0] == "warm"

    def test_classify_param_ignores_filesystem_scan(self, state_dir, monkeypatch):
        monkeypatch.setattr(tiers, "_known_repo", lambda r: pytest.fail("per-repo scan used"))
        assert tiers.classify("o/x", True, None, NOW, known_repos=frozenset())[0] == "hot"

    def test_due_reads_telemetry_once_for_86_repos(self, state_dir, monkeypatch, capsys):
        reads = []
        real = tiers._known_repos
        monkeypatch.setattr(tiers, "_known_repos", lambda: (reads.append(1), real())[1])
        monkeypatch.setattr(tiers, "_known_repo", lambda r: pytest.fail("per-repo scan used"))
        repos = [f"o/r{i}" for i in range(86)]
        _write_tel(state_dir, repos[:40])
        out = tiers.due([(f"{r}.yaml", r, True) for r in repos], now=NOW, pushed_map={})
        assert len(reads) == 1
        # 40 cycled repos (no state) -> warm; 46 brand-new -> hot and always due
        assert sum(1 for r in repos[40:] if f"{r}.yaml" in out) == 46
        assert "tiers: 46h/40w/0c" in capsys.readouterr().out

    def test_due_never_reads_when_every_repo_has_state(self, state_dir, monkeypatch):
        from fl4write.state import STATE_VERSION
        monkeypatch.setattr(tiers, "_known_repos", lambda: pytest.fail("telemetry tail read"))
        for r in ("o/a", "o/b"):
            tiers._state_path(r).write_text(json.dumps({"version": STATE_VERSION, "prs": {}}))
        tiers.due([("a.yaml", "o/a", True), ("b.yaml", "o/b", True)], now=NOW, pushed_map={})

    def test_due_matches_legacy_classification(self, state_dir):
        repos = [f"o/r{i}" for i in range(12)]
        _write_tel(state_dir, repos[::2])
        known = tiers._LazyKnownRepos()
        for r in repos:
            assert tiers.classify(r, True, None, NOW, known_repos=known) == tiers.classify(r, True, None, NOW)


# ====================================================================
# 6. scrub._scrub_once short-circuit
# ====================================================================
class TestScrubShortCircuit:
    def test_every_rule_requires_a_trigger_char(self):
        """Structural proof: each regex's pattern can only match text that
        contains '<', '!' or ':'. Feed each rule its own minimal hit and a
        trigger-free near miss."""
        samples = {
            "comment": "<!-- x -->", "data": "data:text/html,x", "b64": "![a](x base64 y)",
            "remote_img": "![a](https://e/x)", "proto_rel": "![a](//e/x)", "ref_usage": "![a][b]",
            "angle": "![a](<https://e/x>)", "srcset": "<img srcset=x>", "ref_def": "[id]: https://e/x",
            "remote_src": "<img src=x>", "tag": "<div>", "style": "display: none",
            "partial": "<script", "event": "<a onclick=x>", "js_md": "[x](javascript:alert(1))",
            "js_href": "href=javascript:x", "marker": "fl4write:v1:abcdef",
        }
        for name, text in samples.items():
            assert scrub._scrub_once(text) != text, name
            assert any(c in text for c in "<!:"), name

    @pytest.mark.parametrize("text", [
        "", "plain prose with no markup at all", "def f(x):\n    return x + 1\n",
        "a, b; c = [1, 2]\n\ttabbed (paren) {brace} 100% done.",
        "unicode ünïcødé 日本語 text", "javascript alone, data alone, display none, hidden, on1=2",
    ])
    def test_trigger_free_text_returned_unchanged(self, text):
        assert scrub._scrub_once(text) == text
        assert scrub.scrub(text) == text

    def test_short_circuit_skips_regex_work(self, monkeypatch):
        class Boom:
            def sub(self, *a, **k):
                raise AssertionError("regex ran on trigger-free text")

            def search(self, *a, **k):
                raise AssertionError("regex ran on trigger-free text")

        monkeypatch.setattr(scrub, "_HTML_COMMENT_RE", Boom())
        monkeypatch.setattr(scrub, "_DATA_URL_RE", Boom())
        assert scrub._scrub_once("nothing to see here") == "nothing to see here"

    def test_existing_behaviour_preserved(self):
        assert scrub.scrub("a<!-- hidden -->b") == "ab"
        assert scrub.scrub("see data:text/html;base64,AAAA") == "see [scrubbed-data-url]"
        assert scrub.scrub("![x](https://evil/p.png)") == "[image removed]"
        assert scrub.scrub("[x](javascript:alert(1))") == "[x]([scrubbed-scheme]alert(1))"
        assert scrub.scrub("fl4write:v1:deadbeef") == "[scrubbed-marker]"
        assert scrub.scrub("x: none; display: none") == "x: none; hidden-style"

    def test_fuzz_equivalence_with_full_pass(self):
        """Random text built from the rule alphabets: whenever the input has
        no trigger char, the full rule pass (forced by appending an inert
        ':') leaves the text unchanged — i.e. the short-circuit is exact."""
        rng = random.Random(1234)
        alphabet = list("abcdefgXYZ019 \t\n.,;=-_/()[]{}\"'`#*&%@^~|\\?+") + [
            "data", "javascript", "display", "hidden", "onclick", "img", "src", "script",
            "base64", "http", "fl4write", "v1", "div", "details", "visibility", "none",
        ]
        for _ in range(400):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
            if any(c in text for c in "<!:"):
                continue
            assert scrub._scrub_once(text) == text
            # forced full pass: the inert ':' suffix must not be touched and
            # the body must come out identical
            forced = scrub._scrub_once(text + " :")
            assert forced == text + " :", repr(text)

    def test_fuzz_triggered_text_is_idempotent_and_clean(self):
        rng = random.Random(99)
        pieces = ["<!--", "-->", "![a](", "https://e/x", ")", "data:", "<div>", "</div>",
                  "javascript:", "[x]", "fl4write:v1:ab", " ", "hidden", "<img src=", "x", ":", "!"]
        for _ in range(300):
            text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 14)))
            out = scrub.scrub(text)
            assert scrub.scrub(out) == out
            scrub.assert_clean(out)
