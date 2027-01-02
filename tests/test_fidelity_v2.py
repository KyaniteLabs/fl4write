import json

import pytest

from fl4write.config import ModelRoute
from fl4write.fidelity import build_request, build_request_with_model, parse_diff, route_caller, score_pr
from fl4write.fidelity.__main__ import main


def diff(files):
    return "".join(f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
                   f"@@ -1 +1 @@\n{text}\n" for path, text in files)


def test_abstention_has_no_scope_creep():
    assert score_pr(build_request(None, "", ""), parse_diff(diff([("a.py", "+stuff")])), emit=None)["scope_creep"] == []


def test_evidence_cap_does_not_hide_citations():
    req = build_request("- [ ] Add `widget` support", "", "")
    files = [(f"src/f{i}.py", "+widget") for i in range(6)]
    result = score_pr(req, parse_diff(diff(files)), emit=None)
    assert len(result["requirements"][0]["evidence"]) == 4
    assert result["scope_creep"] == []


def test_removal_matches_removed_lines():
    req = build_request("- [ ] Remove legacy `tool_path` parameter", "", "")
    result = score_pr(req, parse_diff(diff([("src/a.py", "-legacy tool_path parameter")])), emit=None)
    assert result["requirements"][0]["verdict"] == "met"


def test_inferred_skips_metadata_and_uses_deliverables():
    body = ("Add retry handling for requests.\n- [x] Implement already done\n"
            "`identifier` appears in the code.\n## Verification\nEnsure tests pass.\n"
            "## Merge Danger\nAvoid a risky merge.\n### Configuration\n| package | version |\n"
            "## Deliverables\nThe client should retry failures.\n")
    req = build_request(None, "A title", body)
    assert [r.quote for r in req.requirements] == ["Add retry handling for requests.",
                                                    "The client should retry failures."]


def test_model_checklist_bypass_and_quotes(caplog):
    def fail(*args):
        raise AssertionError("called for checklist")
    assert build_request_with_model("- [ ] Add widgets", "", "", call_model=fail).checklist
    text = "Add widgets to the service. The service must support retries."
    def caller(*_):
        return json.dumps({"requirements": [{"quote": "Add widgets to the service."},
                                            {"quote": "Invented instruction"}, {"quote": 3}]})
    req = build_request_with_model(text, "", "", call_model=caller)
    assert req.extraction == "model" and [r.quote for r in req.requirements] == ["Add widgets to the service."]
    assert "dropped unquoted model requirement" in caplog.text


@pytest.mark.parametrize("caller", [lambda *_: "{", lambda *_: (_ for _ in ()).throw(RuntimeError("offline"))])
def test_model_errors_abstain(caller):
    req = build_request_with_model("Add widgets to the service.", "", "", call_model=caller)
    assert req.unscored_reason == "model_unavailable"
    assert score_pr(req, parse_diff(diff([("a.py", "+widgets")])), emit=None)["status"] == "unscored"


def test_untrusted_credentialed_endpoint_rejected():
    with pytest.raises(ValueError):
        route_caller(ModelRoute(endpoint="https://example.invalid/v1", model="x", key_env="KEY"))


def test_cli_model_requires_config(capsys):
    assert main(["metrics", "--labels", "missing", "--extractor", "model"]) == 2
    assert "--model-config" in capsys.readouterr().err


def test_companion_exclusions():
    req = build_request("- [ ] Add `widget` support", "", "")
    files = [("src/widget.py", "+widget"), ("tests/test_widget.py", "+assert True"),
             ("README.md", "+widget documentation"), (".gitignore", "+widget")]
    assert score_pr(req, parse_diff(diff(files)), emit=None)["scope_creep"] == []


def test_cli_model_with_config(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace
    from fl4write import config
    from fl4write.fidelity import __main__ as cli

    monkeypatch.setattr(config, "load_config", lambda _: SimpleNamespace(model=object()))
    monkeypatch.setattr(config, "assert_credential_endpoints_trusted", lambda *a, **k: None)
    monkeypatch.setattr(cli, "route_caller", lambda _: lambda *_: '{"requirements": [{"quote": "Add widgets support"}]}')
    request = tmp_path / "request.txt"
    request.write_text("Add widgets support", encoding="utf-8")
    patch = tmp_path / "change.diff"
    patch.write_text(diff([("src/a.py", "+widgets support")]), encoding="utf-8")
    assert main(["score", "--request", str(request), "--diff", str(patch), "--extractor", "model",
                 "--model-config", str(tmp_path / "config.yaml")]) == 0
    assert json.loads(capsys.readouterr().out)["extraction"] == "model"


def test_scrub_placeholders_are_not_extracted_as_anchors():
    req = build_request("- [ ] Update `[redacted]` and `<url>` for `retry_budget` handling", "", "")
    r = req.requirements[0]
    assert "redacted" not in r.anchors and "redacted" not in r.keywords
    assert "retry_budget" in r.anchors


def test_negative_prohibition_requires_all_prose_keywords():
    req = build_request("Never overwrite verified actuals.", "", "")
    partial_hit = score_pr(req, parse_diff(diff([("src/a.py", "+verified = True")])), emit=None)
    assert partial_hit["requirements"][0]["verdict"] == "met"
    full_hit = score_pr(req, parse_diff(diff([("src/a.py", "+# overwrite verified actuals")])), emit=None)
    assert full_hit["requirements"][0]["verdict"] == "dropped"


def test_inferred_emits_no_scope_creep_while_linked_keeps_it():
    body = "Add `widget` handling to the service.\n\nThis body is long enough to trigger inferred sentence extraction."
    seen = parse_diff(diff([("src/widget.py", "+widget = 1"), ("src/unrelated.py", "+other = 2")]))
    inferred = score_pr(build_request(None, "Add widget", body), seen, emit=None)
    linked = score_pr(build_request("- [ ] Add `widget` handling", "Add widget", ""), seen, emit=None)
    assert inferred["source"] == "inferred" and inferred["scope_creep"] == []
    assert linked["source"] == "linked" and linked["scope_creep"] == ["src/unrelated.py"]


def test_inferred_skips_past_tense_narration_and_keeps_modal_forward_requirement():
    body = ("The old endpoint was never rate-limited.\n"
            "The unscoped name was never published.\n"
            "The endpoint was never protected, so requests must validate tokens.\n"
            "Fix (test-side; product untouched) by keeping retries bounded.")
    req = build_request(None, "Rate limiting", body)
    quotes = [r.quote for r in req.requirements]
    assert quotes == [
        "The endpoint was never protected, so requests must validate tokens.",
        "Fix (test-side; product untouched) by keeping retries bounded.",
    ]
