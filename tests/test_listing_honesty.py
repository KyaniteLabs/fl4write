"""Honest cycle summary (t_0a2166a1): listing failures are ERRORS. The
cycle line counts them and the CLI exit code turns nonzero, so a 403-blind
arm can never aggregate as "ok" (live 2026-11-20 17:00/18:00: 56 x HTTP
403 listings, cycle summary "16 ok / 0 errors")."""
import json

from fl4write import cli
from fl4write.engine import run_cycle
from fl4write.forges import ForgeError

from test_fl4write import FakeForge, make_config, make_pr


def _cycle(tmp_path, monkeypatch, forge, **over):
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr": json.dumps({"findings": []}))
    c = make_config(**over)
    return run_cycle(c, tmp_path / "s.json", get_diff=lambda pr: ({"x.py"}, "d"))


class TestListingHonesty:
    def test_primary_listing_failure_is_counted_and_fatal(self, tmp_path, monkeypatch):
        forge = FakeForge()

        def boom(repo):
            raise ForgeError(
                "forgejo GET /repos/simon/noise.sh/pulls?state=open: HTTP 403")
        forge.list_open_prs = boom
        r = _cycle(tmp_path, monkeypatch, forge)
        assert r.listing_failures == 1
        assert cli.cycle_exit_code(r) == 1
        assert "listing_failures=1" in cli.format_cycle_line(r, make_config())
        assert any("primary unreachable" in a and "403" in a for a in r.alerts)

    def test_healthy_cycle_stays_ok(self, tmp_path, monkeypatch):
        forge = FakeForge()
        forge.prs = []
        r = _cycle(tmp_path, monkeypatch, forge)
        assert r.listing_failures == 0
        assert cli.cycle_exit_code(r) == 0
        assert "listing_failures=0" in cli.format_cycle_line(r, make_config())

    def test_postmerge_listing_failure_counts(self, tmp_path, monkeypatch):
        forge = FakeForge()
        forge.prs = []

        def boom(repo, since):
            raise ForgeError(
                "forgejo GET /repos/simon/noise.sh/pulls?state=closed: HTTP 403")
        forge.list_merged_prs = boom
        r = _cycle(tmp_path, monkeypatch, forge, post_merge={"enabled": True})
        assert r.listing_failures >= 1
        assert cli.cycle_exit_code(r) == 1
        assert any("post-merge listing failed" in a for a in r.alerts)

    def test_model_park_is_visible_but_not_an_error(self, tmp_path, monkeypatch):
        """Parked reviews degrade loudly (counter + alert) but stay rc 0:
        the lane is honest about a down plane without crying broken arm."""
        forge = FakeForge()
        forge.prs = [make_pr()]
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        # NOTE: no _cycle helper here — it monkeypatches a healthy model in
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr": (_ for _ in ()).throw(RuntimeError("HTTP 402")))
        r = run_cycle(make_config(), tmp_path / "s.json",
                      get_diff=lambda pr: ({"x.py"}, "d"))
        assert r.model_parked == 1
        assert "model_parked=1" in cli.format_cycle_line(r, make_config())
        assert cli.cycle_exit_code(r) == 0
