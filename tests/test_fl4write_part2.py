"""Split from test_fl4write.py (structure ceiling: <=800 significant lines per file).

fl4write test suite — the ralplan test-spec criteria + the executable
"""
from __future__ import annotations

import json
from pathlib import Path
import pytest
from fl4write import config as cfg
from fl4write import fixlane, renderer
from fl4write.engine import run_cycle
from fl4write.models import Finding
from test_fl4write import (
    make_config,
    make_pr,
    FakeForge,
)


@pytest.mark.parametrize("cfg_path", sorted(
    [str(p) for p in Path(__file__).parent.parent.glob("*.fl4write.yaml")]
), ids=lambda p: Path(p).name)
def test_all_fleet_configs_load(cfg_path, monkeypatch):
    """Every fleet config loads against the strict schema (audit E8: 1-of-31
    coverage). Set the token env vars the schemas now require, the LAN model
    endpoint the tracked fl4write config takes from the environment (Lever 3b:
    ${FL4WRITE_MODEL_ENDPOINT} placeholder), and the Forgejo api_base the
    *.fj configs take likewise (${FL4WRITE_FORGEJO_API_BASE}, 2026-11-01) —
    test seams only, never production defaults."""
    import os
    for name in ("CODESITTER_GITHUB_TOKEN", "CODESITTER_DEEPSEEK_KEY",
                 "CODESITTER_FORGEJO_TOKEN", "FL4WRITE_MODEL_ENDPOINT",
                 "FL4WRITE_FORGEJO_API_BASE"):
        if name not in os.environ:
            monkeypatch.setenv(
                name,
                "http://192.168.1.72:8908/v1/chat/completions"
                if name == "FL4WRITE_MODEL_ENDPOINT"
                else "http://forgejo.invalid:3000/api/v1"
                if name == "FL4WRITE_FORGEJO_API_BASE"
                else "test")
    c = cfg.load_config(cfg_path)
    assert c.repo and "/" in c.repo


class TestModuleGaps:
    """Audit F14: appauth/metrics/cli had zero direct tests."""

    def test_appauth_defaults_and_resolver_signature(self):
        from fl4write import appauth
        assert appauth.APP_ID == 3592379
        assert callable(appauth.resolve_installation_id)
        assert appauth._TOKEN_TTL < 3600  # refresh margin inside the 1h expiry

    def test_metrics_resolution_signals(self):
        from fl4write import metrics
        forge = FakeForge()
        # one current finding + one resolved marker in "our" comment
        forge.posts = [(1, renderer.render_review(
            make_pr(), [], make_config(), "h1",
            previous_findings=[Finding(rule_id="secrets", severity="Major", path="g.py", line=2,
                                       category="C", message="m")]))]
        sig = metrics.comment_signals(forge, "KyaniteLabs/kinocut", 1)
        assert sig is not None and sig["resolved"] == 1

    def test_cli_module_exposes_usage(self):
        from fl4write import cli
        assert callable(cli.main)

    def test_fixlane_merge_accepts_legacy_identity(self):
        c = make_config()
        c = c.model_copy(update={"fix": c.fix.model_copy(update={"merge_own_prs": True})})
        # legacy-slug-authored PR is OURS — must not raise
        from fl4write import mergepolicy
        allow = mergepolicy.MergeDecision(True, "", c.repo, 1, "a" * 40)
        fixlane.merge_own_pr(author="kyanitelabs[bot]", bot_identity="fl4write[bot]",
                             ci_green=True, config=c, merge_decision=allow)


def test_redact_credentials_plural_key_forms():
    """D7-034: plural credential keys (passwords/tokens/secrets) must redact
    their values too — the singular-key rule used a bare key name with \b,
    so 'passwords = abc' matched 'password' + 's' and leaked the value."""
    from fl4write.scrub import redact_credentials
    for key in ("password", "token", "secret"):
        for form in (key, key + "s"):
            out = redact_credentials(f"{form} = abc")
            assert "abc" not in out, f"{form} leaked"
            assert "[redacted]" in out
    # plural key with a multi-word value: whole value redacted
    out = redact_credentials("secrets = mysecret value")
    assert "mysecret" not in out
    assert "value" not in out
    assert "[redacted]" in out
    # singular-key context still survives (my_password)
    assert redact_credentials("my_password = abc") == "my_password = [redacted]"
    # non-assignment Bearer context is NOT redacted (still a real case)
    assert redact_credentials("Authorization: Bearer abc") == "Authorization: Bearer abc"


def test_redact_credentials_multiple_runs():
    """D2: multiple 16+ char runs in one string must ALL be redacted. The 16+
    run loop used to iterate the ORIGINAL text and replace in the already-
    mutated output, so a run following an assignment redaction leaked."""
    from fl4write.scrub import redact_credentials
    out = redact_credentials('token=aaaaaaaaaaaaaaaa=zzzzzzzzzzzzzzzz')
    assert 'zzzzzzzzzzzzzzzz' not in out
    assert 'aaaaaaaaaaaaaaaa' not in out
    assert out.count('[redacted]') == 2
    out2 = redact_credentials('x=aaaaaaaaaaaaaaaa b=zzzzzzzzzzzzzzzz')
    assert 'zzzzzzzzzzzzzzzz' not in out2
    assert 'aaaaaaaaaaaaaaaa' not in out2


def test_redact_credentials_short_slash_secret():
    """D7-035: slash-separated AWS-style secret keys of 16-22 chars leaked
    past the 24-char split-token floor (the '/' breaks the 16+ contiguous-run
    rule). Slash tokens must redact from 16 chars up; dotted tokens (JWTs,
    com.example.Foo identifiers) keep the 24-char floor so legitimate dotted
    identifiers are unaffected."""
    from fl4write.scrub import redact_credentials
    # short slash-separated AWS secret keys (16-22 chars) must be redacted
    for n in (16, 20, 22):
        half = n // 2
        tok = "A" * half + "/" + "B" * (n - half)
        out = redact_credentials("key=" + tok)
        assert tok not in out, f"slash secret of len {n} leaked"
        assert "[redacted]" in out
    # full 30-char AWS secret key still redacted
    full = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert full not in redact_credentials("key=" + full)
    # JWT (dotted, long) still redacted
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    assert jwt not in redact_credentials(jwt)
    # legitimate dotted identifiers stay (24-char floor for dotted tokens)
    assert redact_credentials("com.example.Foo") == "com.example.Foo"
    assert redact_credentials("a.b.c") == "a.b.c"


class TestCycleLineReconciliation:
    """Count-law rigor (2026-09-21): scanned must reconcile as
    reviewed + already_done + mirror_dedup + dep_skipped + deferrals —
    the poll-invariant no-op was the last silent remainder."""

    def test_already_done_counted_on_second_cycle(self, tmp_path, monkeypatch):
        forge = FakeForge()
        forge.prs = [make_pr(number=7)]
        c = make_config(shadow=False)
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr": json.dumps({"findings": []}),
        )
        r1 = run_cycle(c, tmp_path / "s.json", get_diff=lambda pr: ({"x.py"}, "d"))
        r2 = run_cycle(c, tmp_path / "s.json", get_diff=lambda pr: ({"x.py"}, "d"))
        assert r1.scanned == 1 and r1.reviewed == 1 and r1.already_done == 0
        assert r2.scanned == 1 and r2.reviewed == 0 and r2.already_done == 1, \
            "poll-invariant no-op must be counted, never silent"

    def test_mirror_dedup_counted(self, tmp_path, monkeypatch):
        class MirrorFake(FakeForge):
            name = "forgejo"

            def __init__(self):
                super().__init__()
                self.binding = cfg.ForgeBinding(role="mirror", api_base="http://m.local", token_env="T")

        primary = FakeForge()
        primary.prs = [make_pr(number=7)]
        mirror = MirrorFake()
        mirror.prs = [make_pr(number=7)]  # same head SHA -> dedup candidate
        holders = {"http://g.local": primary, "http://m.local": mirror}
        c = make_config(
            shadow=False,
            forges={
                "github": {"role": "primary", "api_base": "http://g.local", "token_env": "GHT"},
                "forgejo": {"role": "mirror", "api_base": "http://m.local", "token_env": "T"},
            }
        )
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: holders[b.api_base])
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr": json.dumps({"findings": []}),
        )
        r = run_cycle(c, tmp_path / "s.json",
                      get_diff=lambda pr: ({"x.py"}, "d"), trigger_reason="mirror")
        assert r.mirror_dedup == 1, "SHA-dedup skip must be counted, never silent"
        assert r.reviewed == 0
