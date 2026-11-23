"""Lane A backports: coverage-note ceiling (PR #20) and verified-secret
protection (PR #31).

* A testing-family finding that names a coverage gap and claims no failing or
  red test is a reminder, not a defect: it lands at Minor.
* A credential proven in the anchored source is always Critical, carries the
  reserved VERIFIED_SECRET_CATEGORY, and the gatekeeper can neither drop nor
  demote it. A model cannot forge the category.
"""

from __future__ import annotations

import json

import pytest

from fl4write import config as cfg
from fl4write import gatekeeper as gk
from fl4write.analyzer import analyze
from fl4write.models import VERIFIED_SECRET_CATEGORY, Finding, PullRequest

RAW = {
    "repo": "KyaniteLabs/fl4write",
    "forges": {
        "github": {
            "role": "primary", "api_base": "https://api.github.com", "token_env": "GHT",
        }
    },
    "model": {"endpoint": "http://model/v1", "model": "test", "key_env": "MK"},
    "review": {"secrets": "never commit secrets",
               "testing-quality": "core logic has tests",
               "security-threat": "mitigations verified"},
    "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
    "shadow": False,
    "ci_watch": {"enabled": True},
    "fix": {"enabled": True, "merge_own_prs": False},
}


def make_config(**over):
    raw = dict(RAW)
    raw.update(over)
    return cfg.RepoConfig.model_validate(raw)


def _analyze(monkeypatch, item, config=None, diff_text=None, files=None):
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr", system=None, **kw: json.dumps({"findings": [item]}),
    )
    return analyze(
        PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40),
        files or {item["path"]}, diff_text or ("diff content " + item["path"]),
        config or make_config(),
    )


# ---------------------------------------------------------------- PR #20
class TestCoverageNoteCeiling:
    """A testing-family finding that names a coverage gap and claims no failing
    or red test is a reminder, not a defect: it lands at Minor (2026-09-17
    reliability baseline — both clean-case false positives were these, at
    Major). Real failure claims keep their severity."""

    def _item(self, message, sev="Major", rule="testing-quality"):
        return {"rule_id": rule, "severity": sev, "path": "users_query.py",
                "line": 3, "category": "c", "message": message}

    @pytest.mark.parametrize("message", [
        # the baseline's two clean-case false positives, verbatim heads
        "The new query function `find_user` is not accompanied by any tests. "
        "The repository law `testing-quality` requires that core logic be tested.",
        "The new logic in `count_lines` is not accompanied by any tests. The "
        "repository law requires that changes to logic ship with tests.",
        "This change ships without tests for the new branch.",
        "The helper is untested.",
    ])
    def test_coverage_gap_lands_minor(self, monkeypatch, message):
        doc = _analyze(monkeypatch, self._item(message))
        assert [f.severity for f in doc.findings] == ["Minor"]

    @pytest.mark.parametrize("sev", ["Critical", "Major"])
    def test_ceiling_applies_from_critical_and_major(self, monkeypatch, sev):
        doc = _analyze(monkeypatch, self._item("The helper is untested.", sev=sev))
        assert [f.severity for f in doc.findings] == ["Minor"]

    def test_tests_rule_alias_also_capped(self, monkeypatch):
        doc = _analyze(monkeypatch, self._item("No tests cover the new parser.", rule="tests"),
                       config=make_config(review={"tests": "logic ships with tests"}))
        assert [f.severity for f in doc.findings] == ["Minor"]

    @pytest.mark.parametrize("message", [
        "The test `test_median_odd_unsorted` fails against the implementation; "
        "there are no tests for the even case either.",
        "No tests were updated and the existing suite is red on this change.",
        "The new parser lacks tests, and test_parse breaks on empty input.",
    ])
    def test_failure_claim_keeps_major(self, monkeypatch, message):
        doc = _analyze(monkeypatch, self._item(message))
        assert [f.severity for f in doc.findings] == ["Major"]

    def test_failing_assertion_without_gap_wording_keeps_major(self, monkeypatch):
        # no failure verb, but no coverage-gap wording either: a real claim
        doc = _analyze(monkeypatch, self._item(
            "The test expects 2 digests but the implementation reports 0."))
        assert [f.severity for f in doc.findings] == ["Major"]

    def test_other_rules_untouched(self, monkeypatch):
        doc = _analyze(monkeypatch, self._item(
            "The new function has no tests and leaks the file handle.", rule="general"))
        assert [f.severity for f in doc.findings] == ["Major"]

    def test_minor_is_not_raised_back(self, monkeypatch):
        doc = _analyze(monkeypatch, self._item("The helper is untested.", sev="Minor"))
        assert [f.severity for f in doc.findings] == ["Minor"]


class TestCoverageRegexes:
    from fl4write.analyzer import _COVERAGE_GAP_RE, _COVERAGE_VERB_RE

    @pytest.mark.parametrize("text", [
        "fails to cover", "failed to fully exercise", "fail to adequately assert",
        "failing to catch", "fails to detect", "fails to verify",
    ])
    def test_verb_re_strips_coverage_constructions(self, text):
        assert self._COVERAGE_VERB_RE.search(text)

    @pytest.mark.parametrize("text", ["failed to compile", "fails to run", "failed to start"])
    def test_verb_re_leaves_real_failures(self, text):
        assert not self._COVERAGE_VERB_RE.search(text)

    @pytest.mark.parametrize("text", [
        "no tests", "missing unit tests", "lacks test", "without any tests",
        "untested", "not covered", "not accompanied", "coverage gap",
        "fails to cover", "failed to fully exercise",
    ])
    def test_gap_re_matches_gap_wording(self, text):
        assert self._COVERAGE_GAP_RE.search(text)

    @pytest.mark.parametrize("text", [
        "expects 2 but reports 0", "the suite is red", "leaks a handle",
    ])
    def test_gap_re_rejects_non_gap_wording(self, text):
        assert not self._COVERAGE_GAP_RE.search(text)


# ---------------------------------------------------------------- PR #31
_SECRETS = make_config(review={"secrets": "no secrets"})


def _diff_with(line):
    return ("diff --git a/cfg.py b/cfg.py\n--- a/cfg.py\n+++ b/cfg.py\n"
            f"@@ -0,0 +1,2 @@\n+{line}\n+x = 1\n")


def _secret_item(message, sev="Critical", path="cfg.py", **extra):
    return {"rule_id": "secrets", "severity": sev, "path": path, "line": 1,
            "category": "c", "message": message, **extra}


@pytest.mark.parametrize("source_line,message,severity", [
    # literal proven in the diff: Critical, whatever the model's wording
    ("KEY = 'AKIAIOSFODNN7EXAMPLE'", "this leaks the AWS key", "Critical"),
    ("KEY = 'AKIAIOSFODNN7EXAMPLE'", "hard-coded credential", "Critical"),
    ("PASSWORD = 'aaaa'", "this leaks the password", "Critical"),
    ("PASSWORD = 'aaaa'", "credential in config", "Critical"),
    # only a mention of a credential name: no literal anywhere -> Nit
    ("# set the API_TOKEN env var", "hard-coded credential", "Nit"),
])
def test_secrets_critical_needs_a_literal_in_the_source(
        monkeypatch, source_line, message, severity):
    doc = _analyze(monkeypatch, _secret_item(message), config=_SECRETS,
                   diff_text=_diff_with(source_line), files={"cfg.py"})
    assert [f.severity for f in doc.findings] == [severity]


def test_literal_only_in_the_model_message_is_not_source_proof(monkeypatch):
    # a literal that only the model's message carries is never source proof
    # (the message is credential-redacted pre-gate): no protected category
    doc = _analyze(monkeypatch,
                   _secret_item("hard-coded credential AKIAIOSFODNN7EXAMPLE"),
                   config=_SECRETS, diff_text=_diff_with("# set the API_TOKEN env var"),
                   files={"cfg.py"})
    assert [f.category for f in doc.findings] == ["c"]
    assert [f.severity for f in doc.findings] == ["Nit"]


def test_only_a_source_proven_secret_gets_the_protected_category(monkeypatch):
    doc = _analyze(monkeypatch, _secret_item("hard-coded credential"), config=_SECRETS,
                   diff_text=_diff_with("KEY = 'AKIAIOSFODNN7EXAMPLE'"), files={"cfg.py"})
    assert [f.category for f in doc.findings] == [VERIFIED_SECRET_CATEGORY]
    doc = _analyze(monkeypatch, _secret_item("hard-coded credential"), config=_SECRETS,
                   diff_text=_diff_with("# set the API_TOKEN env var"), files={"cfg.py"})
    assert [f.category for f in doc.findings] == ["c"]


def test_a_model_cannot_forge_the_protected_category(monkeypatch):
    item = {"rule_id": "security-threat", "severity": "Major", "path": "x.py", "line": 1,
            "category": VERIFIED_SECRET_CATEGORY, "message": "rename this"}
    assert _analyze(monkeypatch, item).findings[0].category == "General"


def test_forged_category_on_unproven_secret_is_stripped(monkeypatch):
    item = _secret_item("hard-coded credential", category=VERIFIED_SECRET_CATEGORY)
    doc = _analyze(monkeypatch, item, config=_SECRETS,
                   diff_text=_diff_with("# set the API_TOKEN env var"), files={"cfg.py"})
    assert [f.category for f in doc.findings] == ["General"]
    assert [f.severity for f in doc.findings] == ["Nit"]


class _Model:
    def __init__(self, monkeypatch, reply):
        self.reply, self.calls = reply, []
        monkeypatch.setattr(gk, "_call_model", self)

    def __call__(self, route, prompt, system=None, **kw):
        self.calls.append(prompt)
        return json.dumps(self.reply)


def _secret():
    return Finding(rule_id="secrets", severity="Critical", path="cfg.py", line=1,
                   category=VERIFIED_SECRET_CATEGORY, message="key")


def test_gatekeeper_neither_drops_nor_demotes_a_verified_secret(monkeypatch):
    secret = _secret()
    nit = Finding(rule_id="style", severity="Major", path="a.py", line=2, message="n")
    keep = Finding(rule_id="bug", severity="Major", path="b.py", line=3, message="b")
    m = _Model(monkeypatch, {"keep": [{"path": "b.py", "line": 3}], "demote": [
        {"path": "cfg.py", "line": 1, "rule_id": "secrets", "severity": "Nit"}]})
    kept, dropped, failed = gk.filter_findings([secret, nit, keep], make_config())
    assert kept == [secret, keep] and secret.severity == "Critical"
    assert (dropped, failed) == (1, False)
    assert "cfg.py" not in m.calls[0]                  # the model never saw it


def test_gatekeeper_keeps_original_order_around_protected_findings(monkeypatch):
    a = Finding(rule_id="r", severity="Major", path="a.py", line=1, message="a")
    secret = _secret()
    b = Finding(rule_id="r", severity="Major", path="b.py", line=2, message="b")
    _Model(monkeypatch, {"keep": [{"path": "a.py", "line": 1}, {"path": "b.py", "line": 2}]})
    kept, dropped, failed = gk.filter_findings([a, secret, b], make_config())
    assert kept == [a, secret, b] and (dropped, failed) == (0, False)


def test_gatekeeper_with_only_verified_secrets_never_calls_the_model(monkeypatch):
    secret = _secret()
    monkeypatch.setattr(gk, "_call_model", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    assert gk.filter_findings([secret], make_config()) == ([secret], 0, False)


def test_gatekeeper_fails_open_for_the_rest_yet_keeps_the_secret(monkeypatch):
    secret = _secret()
    other = Finding(rule_id="r", severity="Major", path="a.py", line=1, message="a")
    _Model(monkeypatch, {"keep": []})                  # drop-all == parse failure
    kept, dropped, failed = gk.filter_findings([secret, other], make_config())
    assert kept == [secret, other] and dropped == 0 and failed is True
