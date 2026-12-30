"""UltraQA regression tests for Wave 1 (security boundaries, config, auth, proxy, scrub)."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from fl4write import (
    appauth,
    capabilities,
    config,
    forge_urls,
    mergepolicy,
    model_proxy,
    scrub,
    writeguard,
)


def _minimal_config_dict(**overrides) -> dict:
    base = {
        "repo": "KyaniteLabs/fl4write",
        "forges": {
            "gh": {
                "role": "primary",
                "api_base": "https://api.github.com",
                "token_env": "GH_TOKEN",
            }
        },
        "model": {
            "endpoint": "http://127.0.0.1:46399/v1/chat/completions",
            "model": "qwen27",
        },
    }
    base.update(overrides)
    return base


def _minimal_gate_dict(**overrides) -> dict:
    gate = {
        "schema_version": 3,
        "repo": "github.com/KyaniteLabs/fl4write",
        "merger": "fl4write[bot]",
        "approver": "kyanite-factory[bot]",
        "repo_scope": {
            "organizations": {"github.com": "KyaniteLabs"},
            "additional_repositories": [],
        },
        "gates": ["ci"],
        "ci_contexts": ["test"],
        "ci_producers": {"test": "github-actions"},
        "required_paths": ["fl4write/**"],
        "old_required_paths": [],
        "visual_states": ["clean"],
        "freshness_seconds": 3600,
        "producers": {"ci": "github-actions"},
        "risk": {
            "paths": {"high": ["fl4write/writeguard.py"], "medium": ["fl4write/**"],
                      "low": ["docs/**"], "additive_flagged": []},
            "documentation_paths": ["docs/**"],
            "rendered_paths": ["dist/**"],
            "low_max_lines": 50,
            "medium_max_lines": 300,
            "low_max_files": 5,
        },
        "identities": {"fl4write[bot]": "agent", "kyanite-factory[bot]": "agent"},
        "trusted_authors": [],
    }
    gate.update(overrides)
    return gate


class TestForgeUrlsAndWriteguard:
    def test_is_github_base_rejects_path_query_fragment_userinfo_and_ctrl(self):
        assert forge_urls.is_github_base("https://api.github.com")
        assert forge_urls.is_github_base("https://api.github.com/")
        assert forge_urls.is_github_base("https://api.github.com:443")
        for bad in (
            "https://api.github.com/repos/evil/repo",
            "https://api.github.com?x=1",
            "https://api.github.com#frag",
            "https://user:pass@api.github.com",
            "https://api.github.com\r\nX-Injected: 1",
            "http://api.github.com",
        ):
            assert not forge_urls.is_github_base(bad), bad

    @pytest.mark.parametrize("path", [
        "/repos/KyaniteLabs/fl4write/../../victim/secret/issues",
        "/repos/KyaniteLabs/fl4write/%2e%2e/%2e%2e/victim/secret",
        "/repos/KyaniteLabs/fl4write/%252e%252e/victim/secret",
        "/repos/KyaniteLabs/fl4write\\..\\victim",
        "//evil.example/repos/KyaniteLabs/fl4write/issues",
        "/repos/KyaniteLabs/fl4write/issues\r\nHost: evil",
        "/repos/./..",
    ])
    def test_writeguard_rejects_traversal_and_smuggled_paths(self, path, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        assert writeguard.repo_from_api_path(path) is None
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_github_write("POST", path, caller="test")
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_forge_write("https://api.github.com", "POST", path, caller="test")

    def test_writeguard_blocks_cross_host_absolute_url_in_path(self, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_github_write(
                "POST", "https://evil.example/repos/KyaniteLabs/fl4write/issues", caller="test"
            )
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_forge_write(
                "https://git.kyanitelabs.tech/api/v1",
                "POST",
                "https://evil.example/repos/KyaniteLabs/fl4write/issues",
                caller="test",
            )

    def test_writeguard_method_allowlist_and_scheme_port_enforcement(self, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        writeguard.check_github_write(" get ", "/repos/other/repo/pulls", caller="test")
        writeguard.check_github_write("HEAD", "/repos/other/repo/pulls", caller="test")
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_github_write("MOVE", "/repos/other/repo/pulls", caller="test")
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_forge_write(
                "http://api.github.com", "POST", "/repos/KyaniteLabs/fl4write/issues", caller="test"
            )
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_forge_write(
                "https://api.github.com:8443", "POST", "/repos/KyaniteLabs/fl4write/issues", caller="test"
            )

    def test_check_git_push_enforces_origin_and_owner(self, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        writeguard.check_git_push(
            "https://github.com/KyaniteLabs/fl4write.git", "KyaniteLabs/fl4write", caller="test"
        )
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_git_push(
                "https://github.com/someoneelse/fl4write.git", "someoneelse/fl4write", caller="test"
            )
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_git_push(
                "http://github.com/KyaniteLabs/fl4write.git", "KyaniteLabs/fl4write", caller="test"
            )
        with pytest.raises(writeguard.OutOfBoundsWrite):
            writeguard.check_git_push(
                "https://evil.example/KyaniteLabs/fl4write.git", "KyaniteLabs/fl4write", caller="test"
            )


class TestMergePolicyHardening:
    def _write_policy(self, tmp_path: Path, monkeypatch, patterns: list[str] | None = None):
        policy_file = tmp_path / "protected-paths.json"
        policy_file.write_text(
            json.dumps({"protected_paths": patterns or ["fl4write/writeguard.py", ".github/workflows/**"]}),
            encoding="utf-8",
        )
        monkeypatch.setenv(mergepolicy.POLICY_ENV, str(policy_file))
        return policy_file

    def test_normalizes_paths_and_protects_directory_symlink_and_bad_previous(self, tmp_path, monkeypatch):
        self._write_policy(tmp_path, monkeypatch)
        for name in ("./fl4write/writeguard.py", "fl4write//writeguard.py", ".github/workflows"):
            dec = mergepolicy.decide(
                repo="KyaniteLabs/fl4write", pr=1, head="a" * 40,
                changed_files=[{"filename": name, "status": "modified"}],
            )
            assert not dec.allowed and dec.reason == mergepolicy.REASON_PROTECTED, name

        dec_bad_prev = mergepolicy.decide(
            repo="KyaniteLabs/fl4write", pr=2, head="a" * 40,
            changed_files=[{"filename": "README.md", "previous_filename": 123, "status": "renamed"}],
        )
        assert not dec_bad_prev.allowed and dec_bad_prev.reason == mergepolicy.REASON_FILES

    @pytest.mark.parametrize("patch", [
        "@@ -1,2 +1,2 @@\n-test_cmd: pytest\n+test_cmd: bash -c evil\n",
        "@@ -1,2 +1,2 @@\n-endpoint: http://127.0.0.1:46399/v1\n+endpoint: https://evil.test/v1\n",
        "@@ -1,2 +1,2 @@\n-shadow: true\n+shadow: false\n",
        "@@ -1,2 +1,2 @@\n-merger: a\n+merger: b\n",
        "@@ -1,1 +1,1 @@\n+{fix: {enabled: true}}\n",
        "@@ -1,2 +1,3 @@\n test_cmd: >\n-  pytest\n+  rm -rf /\n",
        "@@ -1,1 +1,2 @@\n+? repo\n+: evil/repo\n",
        "@@ -1,1 +1,1 @@\n+x: &anchor 1\n",
    ])
    def test_gate_config_diff_blocks_expanded_keys_and_yaml_tricks(self, tmp_path, monkeypatch, patch):
        self._write_policy(tmp_path, monkeypatch)
        dec = mergepolicy.decide(
            repo="KyaniteLabs/fl4write", pr=3, head="b" * 40,
            changed_files=[{"filename": "foo.fl4write.yaml", "status": "modified", "patch": patch}],
        )
        assert not dec.allowed and dec.reason == mergepolicy.REASON_PROTECTED

    def test_load_protected_paths_rejects_oversized_or_non_regular_file(self, tmp_path, monkeypatch):
        big = tmp_path / "big.json"
        big.write_bytes(b" " * (mergepolicy._MAX_POLICY_BYTES + 10))
        monkeypatch.setenv(mergepolicy.POLICY_ENV, str(big))
        with pytest.raises(mergepolicy.PolicyUnavailable):
            mergepolicy.load_protected_paths()

        monkeypatch.setenv(mergepolicy.POLICY_ENV, str(tmp_path))
        with pytest.raises(mergepolicy.PolicyUnavailable):
            mergepolicy.load_protected_paths()


class TestConfigHardening:
    def test_load_config_refuses_env_expansion_when_untrusted(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SECRET_TOKEN", "top-secret-value")
        cfg = tmp_path / ".fl4write.yaml"
        raw = _minimal_config_dict()
        raw["review"] = {"custom": "leak ${SECRET_TOKEN}"}
        cfg.write_text(yaml.safe_dump(raw), encoding="utf-8")

        loaded = config.load_config(cfg, expand_env=True)
        assert "top-secret-value" in loaded.review["custom"]

        with pytest.raises(config.UntrustedConfigError):
            config.load_config(cfg, expand_env=False)

    def test_load_config_rejects_yaml_aliases_and_non_mapping_root(self, tmp_path):
        alias_cfg = tmp_path / "alias.yaml"
        alias_cfg.write_text("a: &x [1, 2]\nb: *x\n", encoding="utf-8")
        with pytest.raises(ValueError, match="aliases"):
            config.load_config(alias_cfg)

        list_cfg = tmp_path / "list.yaml"
        list_cfg.write_text("- a\n- b\n", encoding="utf-8")
        with pytest.raises(ValueError, match="mapping"):
            config.load_config(list_cfg)

    def test_non_github_forge_cannot_claim_gh_token_env(self):
        raw = _minimal_config_dict(
            forges={
                "fj": {
                    "role": "primary",
                    "api_base": "https://git.kyanitelabs.tech/api/v1",
                    "token_env": "GH_TOKEN",
                }
            }
        )
        with pytest.raises(ValidationError, match="reserved for GitHub App auth"):
            config.RepoConfig.model_validate(raw)

    def test_url_userinfo_and_control_chars_rejected(self):
        for bad_url in (
            "https://user:pass@api.github.com",
            "https://api.github.com\r\nX-Evil: 1",
        ):
            raw = _minimal_config_dict()
            raw["model"]["endpoint"] = bad_url
            with pytest.raises(ValidationError):
                config.RepoConfig.model_validate(raw)

    def test_credential_endpoint_trusted_port_normalization_and_scheme_pinning(self):
        assert config.credential_endpoint_trusted(
            "https://api.example.com/v1", trusted="https://api.example.com:443"
        )
        assert not config.credential_endpoint_trusted(
            "http://api.example.com/v1", trusted="https://api.example.com"
        )

    def test_gate_policy_enforces_case_insensitive_d2_and_path_safety(self):
        same_casefold = _minimal_gate_dict(merger="Fl4write[bot]", approver="fl4write[bot]")
        with pytest.raises(ValidationError, match="D2"):
            config.GatePolicy.model_validate(same_casefold)

        bad_doc = _minimal_gate_dict()
        bad_doc["risk"]["documentation_paths"] = ["../escape"]
        with pytest.raises(ValidationError, match="traversal"):
            config.GatePolicy.model_validate(bad_doc)

        bad_req = _minimal_gate_dict(required_paths=["/etc/passwd"])
        with pytest.raises(ValidationError, match="traversal"):
            config.GatePolicy.model_validate(bad_req)

    def test_misc_model_bounds_tone_fork_and_rule_id_on_validate(self):
        with pytest.raises(ValidationError):
            config.RepoConfig.model_validate(_minimal_config_dict(tone_fork_override="roast"))
        with pytest.raises(ValidationError):
            config.RepoConfig.model_validate(_minimal_config_dict(repo="../bad"))
        with pytest.raises(ValidationError):
            config.RepoConfig.model_validate(_minimal_config_dict(bot_login="   "))
        with pytest.raises(ValidationError):
            config.RepoConfig.model_validate(_minimal_config_dict(fix={"max_fix_depth": 99}))
        with pytest.raises(ValidationError):
            config.RepoConfig.model_validate(_minimal_config_dict(review={"bad\nid": "law"}))


class TestAppAuthHardening:
    def test_resolve_installation_rejects_mismatched_account_owner(self, monkeypatch):
        monkeypatch.setattr(appauth, "_make_jwt", lambda: "jwt")
        monkeypatch.setattr(
            appauth,
            "_api",
            lambda url, method="GET": {"id": 42, "account": {"login": "WrongOrg"}},
        )
        with pytest.raises(RuntimeError, match="different account"):
            appauth.resolve_installation_id("KyaniteLabs/fl4write")

    def test_empty_repo_fails_closed_instead_of_org_default(self, monkeypatch):
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **kw: None)
        with pytest.raises(writeguard.OutOfBoundsWrite):
            appauth.get_installation_token(repo="")

    def test_cache_hit_fails_closed_on_key_deletion_or_rotation(self, monkeypatch):
        monkeypatch.setattr(appauth, "_TOKEN_CACHE", {"k": ("tok", time.monotonic(), "real_fp_sha256")})
        monkeypatch.setattr(appauth, "_key_fingerprint", lambda: "")
        assert appauth._cache_hit("k") is None
        monkeypatch.setattr(appauth, "_key_fingerprint", lambda: "rotated_fp_sha256")
        assert appauth._cache_hit("k") is None

    def test_valid_token_rejects_non_ascii_and_whitespace(self):
        assert appauth._valid_token("ghs_validToken123")
        assert not appauth._valid_token("ghs_bad token")
        assert not appauth._valid_token("ghs_bad\u00e9token")
        assert not appauth._valid_token("")

    def test_get_repository_token_rejects_non_dict_response(self, monkeypatch):
        monkeypatch.setattr(appauth, "resolve_installation_id", lambda repo: 123)
        monkeypatch.setattr(appauth, "_cache_hit", lambda key: None)
        monkeypatch.setattr(appauth, "verified_app_login", lambda: "fl4write[bot]")
        monkeypatch.setattr(appauth, "_make_jwt_with_fingerprint", lambda: ("jwt", "fp"))
        monkeypatch.setattr(appauth, "_key_fingerprint", lambda: "fp")

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return b'["not-a-dict"]'

        monkeypatch.setattr(appauth, "_urlopen", lambda req, timeout=15: _Resp())
        with pytest.raises(RuntimeError, match="malformed envelope"):
            appauth.get_repository_token("KyaniteLabs/fl4write", "fl4write[bot]")


class TestModelProxyHardening:
    def test_provider_rejects_non_http_scheme_and_header_injection(self):
        with pytest.raises(model_proxy.ProxyError, match="invalid provider endpoint"):
            model_proxy._provider({"endpoint": "file:///etc/passwd", "key": "", "payload": {}})
        with pytest.raises(model_proxy.ProxyError, match="invalid provider credential"):
            model_proxy._provider({
                "endpoint": "https://api.example.com/v1",
                "key": "secret\r\nX-Injected: 1",
                "payload": {},
            })

    def test_model_proxy_clears_all_credentials_on_exit_and_accepts_int_temp(self, monkeypatch):
        monkeypatch.setenv("TEST_MAIN_KEY", "main-secret")
        monkeypatch.setenv("TEST_SCREEN_KEY", "screen-secret")
        main_route = config.ModelRoute(
            endpoint="http://127.0.0.1:46399/v1/chat/completions",
            model="m1",
            key_env="TEST_MAIN_KEY",
            temperature=0.0,
            max_tokens=100,
        )
        screen_route = config.ModelRoute(
            endpoint="http://127.0.0.1:46422/v1/chat/completions",
            model="m0",
            key_env="TEST_SCREEN_KEY",
            temperature=0.0,
            max_tokens=50,
        )
        proxy = model_proxy.ModelProxy(main_route, max_calls=2, max_output_tokens=200, screen_route=screen_route)
        sel = proxy._selected({
            "endpoint": main_route.endpoint,
            "payload": {
                "model": "m1",
                "temperature": 0,
                "max_tokens": 100,
                "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
            },
        })
        assert sel is not None
        with proxy:
            sock_mode = stat.S_IMODE(os.stat(proxy.socket_path).st_mode)
            assert sock_mode == 0o600
        assert proxy.key == ""
        assert all(key == "" for _, key in proxy._pairs)


class TestScrubAndCapabilitiesHardening:
    def test_scrub_no_redos_on_nested_brackets_and_many_hidden_tags(self):
        t0 = time.monotonic()
        payload = "![" + "\\a" * 5000 + "](https://evil.example/x"
        out = scrub.scrub(payload)
        assert time.monotonic() - t0 < 1.0
        assert isinstance(out, str)

        t1 = time.monotonic()
        hidden_payload = "<a " * 2000 + "hidden"
        out2 = scrub.scrub(hidden_payload)
        assert time.monotonic() - t1 < 1.0
        scrub.assert_clean(out2)

        t2 = time.monotonic()
        long_alnum = "x" * 100_000
        out3 = scrub.redact_credentials(long_alnum)
        assert time.monotonic() - t2 < 1.0
        assert out3 == "[redacted]"

    @pytest.mark.parametrize("payload", [
        "<a on1=2>",
        "<a/onclick=alert(1)>",
        "<template><script>x</script></template>",
        "<input src=https://evil.example/x>",
        "<img srcset=https://evil.example/x",
        '![x](<https://evil.example/x> "title")',
        "[click](java\tscript:alert(1))",
        "<a href=java\nscript:alert(1)>x</a>",
        "da\tta:text/html,<script>x</script>",
        "<a " + " ".join(f"onx{i}=1" for i in range(15)) + ">",
    ])
    def test_scrub_and_assert_clean_agree_on_hostile_html_and_markdown(self, payload):
        cleaned = scrub.scrub(payload)
        scrub.assert_clean(cleaned)

    def test_scrub_preserves_metadata_colon_word(self):
        cleaned = scrub.scrub("metadata:foo is normal prose")
        assert "metadata:foo" in cleaned
        scrub.assert_clean(cleaned)

    def test_redact_credentials_preserves_known_identifiers_and_catches_variants(self):
        text = "getElementById uses secret_token_12345678 and PASSWORD='P@ss!word#1' and ghs_1234567890"
        redacted = scrub.redact_credentials(text)
        assert "getElementById" in redacted
        assert "secret_token_12345678" not in redacted
        assert "P@ss!word#1" not in redacted
        assert "ghs_1234567890" not in redacted
        assert scrub.redact_credentials("Authorization: Bearer abc") == "Authorization: Bearer abc"

    def test_inline_zero_limit_returns_empty(self):
        assert scrub.inline("hello world", limit=0) == ""

    def test_capabilities_readiness_score_clamps_negative_counts(self):
        assert capabilities.readiness_score({"Critical": -5, "Major": -2}) == 100
