"""Bounded Hypothesis property tests for hostile-input and guard boundaries."""

from __future__ import annotations

import os

from hypothesis import given, settings
from hypothesis import strategies as st

from fl4write import analyzer_gates, analyzer_json, config, config_trust, junit_parse, scrub, writeguard
from fl4write.models import Finding

settings.register_profile("ci", max_examples=80, deadline=None, derandomize=True)
settings.register_profile("nightly", max_examples=2000, deadline=None)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))

_EVAL_CFG = config.RepoConfig.model_validate({
    "repo": "KyaniteLabs/fl4write",
    "forges": {
        "forgejo": {
            "role": "primary",
            "api_base": "https://git.kyanitelabs.tech/api/v1",
            "token_env": "CODESITTER_FORGEJO_TOKEN",
        }
    },
    "model": {"endpoint": "http://127.0.0.1:8908/v1/chat/completions", "model": "fuzz", "key_env": ""},
    "review": {"security": "s", "testing-quality": "t", "secrets-config": "s"},
    "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
})
_SEV_RANK = {"Critical": 4, "Major": 3, "Minor": 2, "Nit": 1}


@given(st.text(max_size=400))
def test_scrub_inline_single_line_and_idempotent(text: str) -> None:
    cleaned = scrub.controls(text)
    assert scrub.controls(cleaned) == cleaned
    one_line = scrub.inline(text, 120)
    assert "\n" not in one_line and "\r" not in one_line
    assert len(one_line) <= 120
    full = scrub.scrub(text)
    assert isinstance(full, str)


@given(st.text(max_size=400))
def test_extract_json_returns_dict_or_value_error(text: str) -> None:
    try:
        out = analyzer_json.extract_json(text, envelope_key="findings")
    except ValueError:
        return
    assert isinstance(out, dict)


@given(st.text(max_size=400))
def test_parse_junit_rejects_entity_bombs_and_bad_xml(text: str) -> None:
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "r.xml"
        p.write_text(text, encoding="utf-8", errors="replace")
        try:
            parsed = junit_parse.parse_junit(p)
        except (junit_parse.JUnitParseError, ValueError):
            return
    assert isinstance(parsed, tuple) and len(parsed) == 4


@given(st.text(alphabet=st.characters(min_codepoint=33, max_codepoint=126), min_size=1, max_size=40))
def test_writeguard_and_trust_refuse_arbitrary_external_hosts(host: str) -> None:
    if host.lower() in ("api.github.com", "git.kyanitelabs.tech", "localhost", "127.0.0.1"):
        return
    if host.lower().endswith(".localhost") or host.startswith("["):
        return
    url = f"https://{host}/api/v1"
    assert writeguard.write_allowed(url, "evil/repo") is False
    assert config_trust.credential_endpoint_trusted(url, trusted="") is False


@given(
    st.sampled_from(["Critical", "Major", "Minor", "Nit"]),
    st.sampled_from(["general", "security", "testing-quality", "secrets-config"]),
    st.text(max_size=300),
)
def test_severity_ceilings_never_escalate(severity: str, rule_id: str, message: str) -> None:
    finding = Finding(rule_id=rule_id, severity=severity, path="a.py", line=1, message=message)
    before = _SEV_RANK[finding.severity]
    analyzer_gates.apply_severity_ceilings([finding], _EVAL_CFG, "pr", {}, "")
    assert _SEV_RANK[finding.severity] <= before
