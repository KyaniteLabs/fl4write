"""Regressions for Security review #291 comorbidities and live hourly-cycle fixes.

Covers:
1. mergepolicy._changes_gate_config ASCII-only splitting + non-ASCII line break
   fail-closed guard (U+2028, U+2029, U+0085, VT, FF, FS, GS, RS).
2. exhaustive_core ASCII-only chunking/grounding (_chunks, _validated).
3. telemetry JSONL reader preservation of U+2028/U+2029 inside JSON string values.
4. forges._paginated(..., stop_before=...) early-stop on high-history repos (e.g. liminal)
   while preserving same-second watermarks and fail-closed overflow detection.
5. ag4te.fj.fl4write.yaml rename from devarch-framework.
"""

from __future__ import annotations

import json
import pathlib
import pytest

from fl4write import exhaustive_core, forges, mergepolicy, telemetry
from fl4write.config import ForgeBinding, load_config

ROOT = pathlib.Path(__file__).resolve().parent.parent

_NON_ASCII_SEPS = (
    "\x0b",
    "\x0c",
    "\x1c",
    "\x1d",
    "\x1e",
    "\u0085",
    "\u2028",
    "\u2029",
)


class TestMergePolicyUnicodeLineBreaks:
    def _record(self, patch: str) -> dict:
        return {"filename": "Achiote.fl4write.yaml", "status": "modified", "patch": patch}

    @pytest.mark.parametrize("sep", _NON_ASCII_SEPS)
    def test_inline_separator_hiding_gate_key_fails_closed(self, sep):
        patch = f"@@ -1 +1 @@\n+note: ok{sep}  token_env: SIMON_PAT\n"
        assert mergepolicy._changes_gate_config(self._record(patch)) is True

    @pytest.mark.parametrize("sep", _NON_ASCII_SEPS)
    def test_bare_separator_before_gate_key_fails_closed(self, sep):
        patch = f"@@ -1 +1 @@\n+{sep}token_env: SIMON_PAT\n"
        assert mergepolicy._changes_gate_config(self._record(patch)) is True

    @pytest.mark.parametrize("sep", _NON_ASCII_SEPS)
    def test_context_separator_fails_closed(self, sep):
        patch = f"@@ -1 +1 @@\n gate:{sep}  nested: 1\n+  model: gpt-5\n"
        assert mergepolicy._changes_gate_config(self._record(patch)) is True

    def test_harmless_ascii_config_edit_still_allowed(self):
        patch = "@@ -1 +1 @@\n-  model: gpt-4o\n+  model: gpt-5\n"
        assert mergepolicy._changes_gate_config(self._record(patch)) is False


class TestExhaustiveCoreAsciiLines:
    @pytest.mark.parametrize("sep", ("\u2028", "\u2029", "\u0085", "\x0b", "\x0c"))
    def test_chunks_and_validated_reject_forged_unicode_line_numbers(self, sep):
        source = f'x = 1{sep}secret = "forged"\n'
        chunks = list(exhaustive_core._chunks(source, limit=4096))
        assert chunks == [(1, 1, source)]

        # Forged line 2 does not exist physically; _validated drops it.
        forged = {"findings": [{"path": "a.py", "line": 2, "evidence": 'secret = "forged"'}]}
        assert exhaustive_core._validated(forged, "a.py", 1, 1, source) == []

        # Physical line 1 still grounds cleanly.
        real = {"findings": [{"path": "a.py", "line": 1, "evidence": "x = 1"}]}
        out = exhaustive_core._validated(real, "a.py", 1, 1, source)
        assert len(out) == 1 and out[0]["line"] == 1


class TestTelemetryAsciiLines:
    def test_unicode_line_separator_inside_json_record_does_not_split_jsonl(self, tmp_path, monkeypatch):
        stream = tmp_path / "telemetry.jsonl"
        rec = {
            "kind": "model_call",
            "model": "qwen27",
            "ok": True,
            "prompt_tokens": 10,
            "completion_tokens": 5,
            "note": "line1\u2028line2\u2029end",
        }
        # Write raw unescaped U+2028/U+2029 inside the JSON string value
        raw_line = json.dumps(rec, ensure_ascii=False)
        assert "\u2028" in raw_line and "\u2029" in raw_line
        stream.write_text(raw_line + "\n", encoding="utf-8")
        monkeypatch.setattr(telemetry, "_STREAM", None)
        monkeypatch.setattr(telemetry, "_STREAM_ENV", None)
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(stream))

        events = telemetry.read_events(limit=10)
        assert len(events) == 1
        assert events[0]["note"] == "line1\u2028line2\u2029end"
        snap = telemetry.calibration_snapshot(recent=10)
        assert snap == {"qwen27": "1/1 ok, 15 tok"}


class TestMergedPrPaginationEarlyStop:
    @staticmethod
    def _adapter(adapter_cls, monkeypatch):
        monkeypatch.setenv("TEST_FORGE_TOK", "tok")
        return adapter_cls(
            ForgeBinding(
                role="primary",
                api_base="https://forge.example/api/v1",
                token_env="TEST_FORGE_TOK",
            )
        )

    @staticmethod
    def _row(num: int, updated_at: str, merged_at: str | None) -> dict:
        return {
            "number": num,
            "title": f"PR {num}",
            "body": "",
            "user": {"login": "alice"},
            "head": {"sha": f"{num:040x}", "ref": f"b-{num}", "repo": {"full_name": "o/r"}},
            "base": {"ref": "main"},
            "updated_at": updated_at,
            "merged": merged_at is not None,
            "merged_at": merged_at,
        }

    @pytest.mark.parametrize("adapter_cls", (forges.GitHubAdapter, forges.ForgejoAdapter))
    def test_high_history_repo_stops_early_without_tripping_10_page_cap(self, adapter_cls, monkeypatch):
        # 12 full pages (600 historical closed PRs); only page 1 has PRs after since.
        # time-rot-safe: fixed synthetic timestamps for pagination boundary math
        since = "2026-06-15T00:00:00Z"
        pages: dict[int, list[dict]] = {}
        pages[1] = [
            self._row(600, "2026-06-15T12:00:00Z", "2026-06-15T12:00:00Z"),
            self._row(599, "2026-06-15T00:00:00Z", "2026-06-15T00:00:00Z"),
        ] + [
            self._row(598 - i, "2026-06-14T23:00:00Z", "2026-06-14T23:00:00Z")
            for i in range(48)
        ]
        for pg in range(2, 13):
            pages[pg] = [
                self._row(550 - (pg - 2) * 50 - i, "2026-06-10T00:00:00Z", "2026-06-10T00:00:00Z")
                for i in range(50)
            ]

        adapter = self._adapter(adapter_cls, monkeypatch)
        seen_pages: list[str] = []

        def fake_call(method, path, data=None):
            seen_pages.append(path)
            pg = int(path.split("page=")[1].split("&")[0])
            return pages[pg]

        monkeypatch.setattr(adapter, "_call", fake_call)
        prs = adapter.list_merged_prs("o/r", since)
        assert [p.number for p in prs] == [599, 600]
        # Stopped after page 1 because updated[-1] (2026-06-14T23:00:00Z) < since.
        assert len(seen_pages) == 1
        if adapter.name == "forgejo":
            assert "sort=recentupdate" in seen_pages[0]

    @pytest.mark.parametrize("adapter_cls", (forges.GitHubAdapter, forges.ForgejoAdapter))
    def test_same_second_tail_does_not_stop_early(self, adapter_cls, monkeypatch):
        # time-rot-safe: fixed synthetic timestamps for same-second boundary pin
        since = "2026-06-15T00:00:00Z"
        page1 = [self._row(100 - i, since, since) for i in range(50)]
        page2 = [self._row(50, since, since)]

        adapter = self._adapter(adapter_cls, monkeypatch)
        seen: list[int] = []

        def fake_call(method, path, data=None):
            pg = int(path.split("page=")[1].split("&")[0])
            seen.append(pg)
            return page1 if pg == 1 else page2

        monkeypatch.setattr(adapter, "_call", fake_call)
        prs = adapter.list_merged_prs("o/r", since)
        assert seen == [1, 2]
        assert len(prs) == 51

    @pytest.mark.parametrize("adapter_cls", (forges.GitHubAdapter, forges.ForgejoAdapter))
    def test_ten_full_pages_all_newer_than_since_still_fail_closed(self, adapter_cls, monkeypatch):
        # time-rot-safe: fixed synthetic timestamps for fail-closed cap pin
        since = "2026-06-15T00:00:00Z"
        adapter = self._adapter(adapter_cls, monkeypatch)

        def fake_call(method, path, data=None):
            pg = int(path.split("page=")[1].split("&")[0])
            return [
                self._row(1000 - pg * 50 - i, "2026-06-16T00:00:00Z", "2026-06-16T00:00:00Z")
                for i in range(50)
            ]

        monkeypatch.setattr(adapter, "_call", fake_call)
        with pytest.raises(forges.ForgeError, match="stopped at 10 FULL pages"):
            adapter.list_merged_prs("o/r", since)

    def test_non_monotonic_page_does_not_early_stop(self, monkeypatch):
        # time-rot-safe: fixed synthetic timestamps for monotonicity guard
        since = "2026-06-15T00:00:00Z"
        # Out-of-order page (older then newer then older) must not trust updated[-1] < since
        page1 = (
            [self._row(1, "2026-06-14T00:00:00Z", "2026-06-14T00:00:00Z")]
            + [self._row(2, "2026-06-16T00:00:00Z", "2026-06-16T00:00:00Z")]
            + [self._row(3 + i, "2026-06-13T00:00:00Z", "2026-06-13T00:00:00Z") for i in range(48)]
        )
        page2 = [self._row(99, "2026-06-16T01:00:00Z", "2026-06-16T01:00:00Z")]
        adapter = self._adapter(forges.ForgejoAdapter, monkeypatch)
        seen: list[int] = []

        def fake_call(method, path, data=None):
            pg = int(path.split("page=")[1].split("&")[0])
            seen.append(pg)
            return page1 if pg == 1 else page2

        monkeypatch.setattr(adapter, "_call", fake_call)
        prs = adapter.list_merged_prs("o/r", since)
        assert seen == [1, 2]
        assert [p.number for p in prs] == [2, 99]


def test_ag4te_config_replaces_renamed_devarch_framework(monkeypatch):
    monkeypatch.setenv("FL4WRITE_FORGEJO_API_BASE", "https://git.kyanitelabs.tech/api/v1")
    assert not (ROOT / "devarch-framework.fj.fl4write.yaml").exists()
    cfg = load_config(ROOT / "ag4te.fj.fl4write.yaml")
    assert cfg.repo == "KyaniteLabs/ag4te"
