"""GH #56: no silent broad exception handler.

A broad ``except Exception`` that neither re-raises, nor logs, nor hands the
failure onward as data makes a failure vanish: the cycle keeps running on a
degraded assumption with nothing in the log to explain it. Five such handlers
remained on main after the Tranche 1 hardening: both omni HEAD probes, the
combined-status probe, the protected-path changed-file read and the cadence
``pushed_at`` probe.

Part 1 pins the behaviour of those sites (the failure is logged and the
degradation is unchanged). Part 2 is a static tripwire: every broad handler
must raise, log, propagate the exception as data, or carry an explicit,
reasoned entry in ``ALLOWED_SILENT``.
"""
from __future__ import annotations

import ast
import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from fl4write import engine_omni, executor_merge, exhaustive_fix, mergepolicy, tiers, writeguard
from fl4write.telemetry import TelemetryCustodyError
from test_fl4write import make_config

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "fl4write"
_LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical"}


def _oob():
    return writeguard.OutOfBoundsWrite("oob", reason="test", host="h", repo="o/r", method="GET", caller="test")


# --------------------------------------------------------------------------- #
# Part 1 — the remaining silent sites now log (behaviour otherwise unchanged)
# --------------------------------------------------------------------------- #

class _DeadForge:
    """Answers nothing: every probe raises."""

    def __init__(self, sha: str | None = None):
        self._sha = sha

    def head_check_runs(self, repo):
        raise RuntimeError("forge down")

    def head_sha(self, repo):
        if self._sha is None:
            raise RuntimeError("forge down too")
        return self._sha


class TestRemainingSitesLog:
    def test_omni_head_probe_logs_both_failures_and_returns_none(self, caplog):
        with caplog.at_level(logging.WARNING, logger="fl4write.engine_omni"):
            assert engine_omni._probe_head(_DeadForge(), "o/r") is None
        messages = [record.getMessage() for record in caplog.records]
        assert "omni head probe failed on o/r (RuntimeError: forge down) — trying the commit-sha anchor" in messages
        assert "omni commit-sha probe failed on o/r (RuntimeError: forge down too) — no trusted HEAD anchor" in messages[1]

    def test_omni_head_probe_logs_once_when_the_fallback_answers(self, caplog):
        sha = "a" * 40
        with caplog.at_level(logging.WARNING, logger="fl4write.engine_omni"):
            assert engine_omni._probe_head(_DeadForge(sha), "o/r") == sha
        messages = [record.getMessage() for record in caplog.records]
        assert len(messages) == 1 and "omni head probe failed on o/r" in messages[0]

    def test_combined_status_probe_logs_and_fails_closed(self, caplog, monkeypatch):
        def down(*_args, **_kwargs):
            raise RuntimeError("gh down")

        monkeypatch.setattr(executor_merge._ex, "_gh_api", down)
        with caplog.at_level(logging.WARNING, logger="fl4write.executor"):
            assert executor_merge._combined_status(make_config(), "b" * 40) is None
        assert [record.getMessage() for record in caplog.records] == [
            "combined-status probe failed for KyaniteLabs/kinocut@bbbbbbbbbbbb (RuntimeError: gh down) — treated as not green"]

    def test_combined_status_probe_still_raises_custody_and_writeguard(self, monkeypatch):
        for exc in (TelemetryCustodyError("custody"), _oob()):
            def raise_it(*_args, _exc=exc, **_kwargs):
                raise _exc

            monkeypatch.setattr(executor_merge._ex, "_gh_api", raise_it)
            with pytest.raises(type(exc)):
                executor_merge._combined_status(make_config(), "b" * 40)

    def test_protected_decision_logs_and_fails_closed(self, caplog, monkeypatch, tmp_path):
        policy = tmp_path / "protected.json"
        policy.write_text(json.dumps({"protected_paths": ["fl4write/writeguard.py"]}), encoding="utf-8")
        monkeypatch.setenv(mergepolicy.POLICY_ENV, str(policy))
        config = make_config()
        forge = SimpleNamespace(changed_files=lambda repo, number: (_ for _ in ()).throw(RuntimeError("forge down")))

        with caplog.at_level(logging.WARNING, logger="fl4write.exhaustive_fix"):
            decision = exhaustive_fix._protected_decision(forge, config, 7, "a" * 40)
        assert decision.allowed is False  # fail closed: no evidence is not permission
        assert [record.getMessage() for record in caplog.records] == [
            "changed-file list unreadable for KyaniteLabs/kinocut#7 (RuntimeError: forge down) — merge treated as protected"]

    def test_pushed_at_probe_logs_and_schedules_on_stale_timestamps(self, caplog, monkeypatch):
        def down(req, timeout=20):
            raise RuntimeError("api down")

        monkeypatch.setattr(tiers, "_urlopen", down)
        with caplog.at_level(logging.WARNING, logger="fl4write.tiers"):
            assert tiers._probe_pushed("org", "acme", "NO_SUCH_TOKEN") == {}
        assert [record.getMessage() for record in caplog.records] == [
            "pushed_at probe failed (RuntimeError: api down) — scheduling on stale timestamps"]


# --------------------------------------------------------------------------- #
# Part 2 — static tripwire: no silent broad handler without a written reason
# --------------------------------------------------------------------------- #

# (file, enclosing function) -> why the swallow is intentional. Every entry
# is a reviewed decision, not an oversight; add one only with a reason a
# reviewer can check against the code.
ALLOWED_SILENT: dict[tuple[str, str], str] = {
    ("analyzer.py", "_ground_finding"): "a malformed finding row is RETURNED as a (None, 'malformed: …') "
                                        "marker the caller counts; nothing vanishes",
    ("telemetry.py", "_scrub_value"): "a scrubbing failure replaces the value with the visible marker "
                                      "'[unscrubbable]' in the record itself — fail closed, not hidden",
    ("telemetry.py", "_path"): "any failure checking the configured sink path marks every check False, "
                               "so the default safe path is used (fail closed to ~/.fl4write/telemetry.jsonl)",
}


def _is_broad(handler: ast.ExceptHandler) -> bool:
    kind = handler.type
    if kind is None:
        return True  # bare `except:`
    names = [kind.id] if isinstance(kind, ast.Name) else [e.id for e in getattr(kind, "elts", []) if isinstance(e, ast.Name)]
    return any(name in {"Exception", "BaseException"} for name in names)


def _logs_or_propagates(body: list[ast.stmt], exc_name: str | None) -> bool:
    for node in body:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Raise):
                return True
            if isinstance(sub, ast.Call):
                fn = sub.func
                if isinstance(fn, ast.Attribute) and (fn.attr in _LOG_METHODS or fn.attr == "warn"):
                    return True  # log.warning(...), logging.error(...), warnings.warn(...)
                if isinstance(fn, ast.Name) and fn.id == "print" and any(
                        isinstance(k, ast.keyword) and k.arg == "file"
                        and isinstance(k.value, ast.Attribute) and k.value.attr == "stderr"
                        for k in sub.keywords):
                    return True
            if exc_name and isinstance(sub, ast.Name) and sub.id == exc_name:
                return True  # the failure is handed onward as data (str(exc), type(exc), ...)
    return False


def _broad_handlers(tree: ast.AST):
    """(function name, handler, bound exception name) for every broad handler."""
    found = []

    def visit(node: ast.AST, func: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(child, child.name)
            elif isinstance(child, ast.Try):
                for handler in child.handlers:
                    if _is_broad(handler):
                        found.append((func, handler, handler.name))
                visit(child, func)
            else:
                visit(child, func)

    visit(tree, "<module>")
    return found


def test_no_silent_broad_exception_handler_in_the_package():
    offenders: list[str] = []
    for path in sorted(PKG.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        for func, handler, exc_name in _broad_handlers(ast.parse(source, filename=str(path))):
            if _logs_or_propagates(handler.body, exc_name) or (path.name, func) in ALLOWED_SILENT:
                continue
            offenders.append(f"{path.name}:{handler.lineno} in {func}(): "
                             f"{(ast.get_source_segment(source, handler) or '').splitlines()[0].strip()}")
    assert not offenders, "silent broad except (add a log line or an ALLOWED_SILENT reason):\n" + "\n".join(offenders)


def test_allowlist_entries_name_real_silent_handlers():
    # an entry whose handler was fixed (or renamed) must be removed: a stale
    # entry would silently cover a future swallow at the same spot
    for (rel, func), reason in ALLOWED_SILENT.items():
        assert reason.strip(), (rel, func)
        hits = [(h, n) for f, h, n in _broad_handlers(ast.parse((PKG / rel).read_text(encoding="utf-8"))) if f == func]
        assert hits, f"no broad handler left in {rel}:{func}() — drop the stale ALLOWED_SILENT entry"
        assert all(not _logs_or_propagates(h.body, n) for h, n in hits), \
            f"{rel}:{func}() now logs/propagates — drop the stale ALLOWED_SILENT entry"


@pytest.mark.parametrize("source, handled", [
    ("def f():\n    try:\n        g()\n    except Exception:\n        pass\n", False),
    ("def f():\n    try:\n        g()\n    except:\n        pass\n", False),
    ("def f():\n    try:\n        g()\n    except Exception as exc:\n        log.warning('x %s', exc)\n", True),
    ("def f():\n    try:\n        g()\n    except Exception:\n        cleanup()\n        raise\n", True),
    ("def f():\n    try:\n        g()\n    except Exception as exc:\n        return {'error': str(exc)}\n", True),
])
def test_tripwire_tells_a_silent_swallow_from_a_handled_one(source, handled):
    func, handler, exc_name = _broad_handlers(ast.parse(source))[0]
    assert func == "f"
    assert _logs_or_propagates(handler.body, exc_name) is handled


def test_tripwire_ignores_narrow_handlers():
    source = ("def f():\n    try:\n        g()\n    except OSError:\n        pass\n"
              "    except (ValueError, KeyError) as e:\n        pass\n")
    assert not _broad_handlers(ast.parse(source))


def test_gitignore_keeps_secrets_out_of_the_tree():
    lines = [line.strip() for line in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert ".env" in lines or ".env*" in lines
    assert "*.pem" in lines and "*.key" in lines
    # the patterns are not negated back in somewhere below
    assert not any(line.startswith("!") and any(s in line for s in (".env", ".pem", ".key")) for line in lines), lines
