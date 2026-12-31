"""Fleet Slop Signals Database feeds FL4WRITE default review rules (§26)."""
import pytest

from fl4write.capabilities import default_review_rules
from fl4write.slop_signals import BUNDLED, SlopDatabaseError, load_slop_signals, slop_review_rules


def test_bundled_snapshot_loads_with_core_categories(monkeypatch):
    monkeypatch.setenv("FL4WRITE_SLOP_SIGNALS_DB", str(BUNDLED))
    doc = load_slop_signals()
    assert doc["kind"] == "slop-signals-snapshot"
    assert doc["consumer"] == "fl4write"
    assert isinstance(doc["signals"], list) and doc["signals"]
    categories = {signal["category"] for signal in doc["signals"]}
    for needed in ("language", "ui", "code", "architecture", "docs", "agent", "process"):
        assert needed in categories


def test_live_db_override_and_malformed_fail_closed(monkeypatch, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"signals": []}', encoding="utf-8")
    monkeypatch.setenv("FL4WRITE_SLOP_SIGNALS_DB", str(bad))
    with pytest.raises(SlopDatabaseError):
        load_slop_signals()


def test_slop_rules_are_grounded_in_database():
    rules = slop_review_rules()
    assert set(rules) == {"slop-design", "slop-code", "slop-process"}
    for rule_id, law in rules.items():
        assert len(rule_id) <= 80
        assert "`" not in rule_id and "\n" not in rule_id
        assert "slop-signals" in law.lower() or "constitution" in law.lower()
    by_category = {}
    for signal in load_slop_signals()["signals"]:
        by_category.setdefault(signal["category"], set()).add(signal["id"])
    for rule_id, categories in (
        ("slop-design", ("language", "ui", "product", "docs")),
        ("slop-code", ("code", "architecture", "data-ml")),
        ("slop-process", ("agent", "process")),
    ):
        for category in categories:
            assert any(f"- {signal_id} (" in rules[rule_id] for signal_id in by_category[category]), (
                f"{rule_id} does not cover {category}"
            )
    assert "lang-fake-specificity" in rules["slop-design"]
    assert "code-" in rules["slop-code"]
    assert "agent-" in rules["slop-process"]


def test_default_review_rules_include_slop_and_capabilities():
    rules = default_review_rules()
    assert "slop-design" in rules
    assert "production-readiness" in rules
    assert "slop-code" in rules
