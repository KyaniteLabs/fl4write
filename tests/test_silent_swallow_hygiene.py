"""GH #56: silent-swallow hygiene. Broad ``except Exception`` handlers that
neither re-raise, nor log, nor hand the failure onward as data make a failure
vanish: the cycle keeps running on a degraded assumption with nothing in the
log to explain it. The dogfood audit found three (sandbox env user-site probe,
omni HEAD probe, combined-status probe) and the sweep here fixes those plus
the same defect class elsewhere in the package.

Part 1 pins the behaviour of the named sites (the failure is now logged and
the degradation is unchanged). Part 2 is a static tripwire: every broad
handler must raise, log, propagate the exception as data, or carry an
explicit, reasoned entry in ``ALLOWED_SILENT``."""
from __future__ import annotations

import ast
import logging
import re
from pathlib import Path

import pytest

from fl4write import engine_omni, executor, executor_merge

PKG = Path(__file__).resolve().parents[1] / "fl4write"
_LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical"}


# --------------------------------------------------------------------------- #
# Part 1 — the named sites now log (behaviour otherwise unchanged)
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


class TestNamedSitesLog:
    def test_omni_head_probe_logs_both_failures_and_returns_none(self, caplog):
        with caplog.at_level(logging.WARNING, logger="fl4write.engine_omni"):
            assert engine_omni._probe_head(_DeadForge(), "o/r") is None
        msgs = [r.getMessage() for r in caplog.records]
        assert any("omni head probe failed on o/r (RuntimeError: forge down)" in m for m in msgs), msgs
        assert any("omni commit-sha probe failed on o/r (RuntimeError: forge down too)" in m for m in msgs), msgs

    def test_omni_head_probe_logs_once_when_the_fallback_answers(self, caplog):
        sha = "a" * 40
        with caplog.at_level(logging.WARNING, logger="fl4write.engine_omni"):
            assert engine_omni._probe_head(_DeadForge(sha), "o/r") == sha
        msgs = [r.getMessage() for r in caplog.records]
        assert len(msgs) == 1 and "omni head probe failed on o/r" in msgs[0]

    def test_combined_status_probe_logs_and_fails_closed(self, caplog, monkeypatch):
        from test_fl4write import make_config

        def _down(*_a, **_k):
            raise RuntimeError("gh down")
        monkeypatch.setattr(executor_merge._ex, "_gh_api", _down)
        with caplog.at_level(logging.WARNING, logger="fl4write.executor"):
            assert executor_merge._combined_status(make_config(), "b" * 40) is None
        msgs = [r.getMessage() for r in caplog.records]
        assert msgs == ["combined-status probe failed for KyaniteLabs/kinocut@bbbbbbbbbbbb "
                        "(RuntimeError: gh down) — treated as not green"], msgs

    def test_combined_status_probe_still_raises_custody_and_writeguard(self, monkeypatch):
        from fl4write.telemetry import TelemetryCustodyError
        from fl4write.writeguard import OutOfBoundsWrite
        from test_fl4write import make_config

        for exc in (TelemetryCustodyError("custody"),
                    OutOfBoundsWrite("oob", reason="test", host="h", repo="o/r", method="GET", caller="test")):
            def _raise(*_a, _exc=exc, **_k):
                raise _exc
            monkeypatch.setattr(executor_merge._ex, "_gh_api", _raise)
            with pytest.raises(type(exc)):
                executor_merge._combined_status(make_config(), "b" * 40)

    def test_sandbox_env_logs_when_user_site_is_unreadable(self, caplog, monkeypatch, tmp_path):
        import site

        def _down():
            raise RuntimeError("no user site")
        monkeypatch.setattr(site, "getusersitepackages", _down)
        with caplog.at_level(logging.WARNING, logger="fl4write.executor"):
            env = executor._sandbox_env_for(str(tmp_path))
        assert env["HOME"] == str(tmp_path)
        msgs = [r.getMessage() for r in caplog.records]
        assert msgs == ["sandbox env: user-site packages not re-exposed (RuntimeError: no user site)"], msgs


# --------------------------------------------------------------------------- #
# Part 2 — static tripwire: no silent broad handler without a written reason
# --------------------------------------------------------------------------- #

# (file, enclosing function) -> why the swallow is intentional. Every entry
# is a reviewed decision, not an oversight; add one only with a reason a
# reviewer can check against the code.
ALLOWED_SILENT: dict[tuple[str, str], str] = {
    ("analyzer.py", "_ground_finding"): "a malformed finding row is RETURNED as a (None, 'malformed: …') "
                                        "marker the caller counts; nothing vanishes",
    ("cli.py", "_config_error_detail"): "the redaction fallback still reports the error by class name; "
                                        "the config error itself is printed by the caller",
    ("telemetry.py", "record_route"): "in-memory route counters only; custody records have their own "
                                      "raise path (TelemetryCustodyError) in the same module",
    ("telemetry.py", "_scrub_value"): "a scrubbing failure replaces the value with the visible marker "
                                       "'[unscrubbable]' in the record itself — fail closed, not hidden",
    ("telemetry.py", "_path"): "any failure checking the configured sink path marks every check False, "
                               "so the default safe path is used (fail closed to ~/.fl4write/telemetry.jsonl)",
}


def _is_broad(handler: ast.ExceptHandler) -> bool:
    t = handler.type
    names: list[str] = []
    if t is None:
        return True
    if isinstance(t, ast.Name):
        names = [t.id]
    elif isinstance(t, ast.Tuple):
        names = [e.id for e in t.elts if isinstance(e, ast.Name)]
    return any(n in {"Exception", "BaseException"} for n in names)


def _logs_or_propagates(body: list[ast.stmt], exc_name: str | None) -> bool:
    for node in body:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Raise):
                return True
            if isinstance(sub, ast.Call):
                fn = sub.func
                if isinstance(fn, ast.Attribute) and fn.attr in _LOG_METHODS:
                    return True  # log.warning(...), logging.error(...), self._log.info(...)
                if isinstance(fn, ast.Attribute) and fn.attr == "warn":
                    return True  # warnings.warn(...)
                if isinstance(fn, ast.Name) and fn.id == "print" and any(
                        isinstance(k, ast.keyword) and k.arg == "file"
                        and isinstance(k.value, ast.Attribute) and k.value.attr == "stderr"
                        for k in sub.keywords):
                    return True
            if exc_name and isinstance(sub, ast.Name) and sub.id == exc_name:
                return True  # the failure is handed onward as data (str(exc), type(exc), ...)
    return False


def _broad_handlers(tree: ast.AST, rel: str):
    """(function name, handler, exc name) for every broad handler in the module."""
    found = []

    def visit(node: ast.AST, func: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(child, child.name)
            elif isinstance(child, ast.Try):
                for h in child.handlers:
                    if _is_broad(h):
                        found.append((func, h, h.name))
                visit(child, func)
            else:
                visit(child, func)

    visit(tree, "<module>")
    for func, h, name in found:
        yield func, h, name


def test_no_silent_broad_exception_handler_in_the_package():
    offenders: list[str] = []
    for path in sorted(PKG.glob("*.py")):
        rel = path.name
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for func, handler, exc_name in _broad_handlers(tree, rel):
            if _logs_or_propagates(handler.body, exc_name):
                continue
            if (rel, func) in ALLOWED_SILENT:
                continue
            src = ast.get_source_segment(path.read_text(encoding="utf-8"), handler) or ""
            offenders.append(f"{rel}:{handler.lineno} in {func}(): {src.splitlines()[0].strip()}")
    assert not offenders, "silent broad except (add a log line or an ALLOWED_SILENT reason):\n" + \
        "\n".join(offenders)


def test_allowlist_entries_name_real_handlers():
    # an allowlist entry whose handler was fixed (or renamed) must be removed:
    # stale entries would silently cover a future silent swallow at the same spot
    for (rel, func), reason in ALLOWED_SILENT.items():
        assert reason.strip(), (rel, func)
        path = PKG / rel
        assert path.is_file(), rel
        tree = ast.parse(path.read_text(encoding="utf-8"))
        hits = [(f, h, n) for f, h, n in _broad_handlers(tree, rel) if f == func]
        assert hits, f"no broad handler left in {rel}:{func}() — drop the stale ALLOWED_SILENT entry"
        assert all(not _logs_or_propagates(h.body, n) for _, h, n in hits), \
            f"{rel}:{func}() now logs/propagates — drop the stale ALLOWED_SILENT entry"


def test_tripwire_catches_a_silent_swallow_and_passes_a_logged_one():
    silent = ast.parse("def f():\n    try:\n        g()\n    except Exception:\n        pass\n")
    assert not _logs_or_propagates(list(_broad_handlers(silent, "x"))[0][1].body, None)
    logged = ast.parse("def f():\n    try:\n        g()\n    except Exception as exc:\n        log.warning('x %s', exc)\n")
    assert _logs_or_propagates(list(_broad_handlers(logged, "x"))[0][1].body, "exc")
    raised = ast.parse("def f():\n    try:\n        g()\n    except Exception:\n        cleanup()\n        raise\n")
    assert _logs_or_propagates(list(_broad_handlers(raised, "x"))[0][1].body, None)
    data = ast.parse("def f():\n    try:\n        g()\n    except Exception as exc:\n        return {'error': str(exc)}\n")
    assert _logs_or_propagates(list(_broad_handlers(data, "x"))[0][1].body, "exc")
    # narrow handlers are not in scope at all
    narrow = ast.parse("def f():\n    try:\n        g()\n    except OSError:\n        pass\n")
    assert not list(_broad_handlers(narrow, "x"))


def test_gitignore_keeps_secrets_out_of_the_tree():
    ignores = (Path(__file__).resolve().parents[1] / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in (".env", "*.pem", "*.key"):
        assert pattern in ignores, pattern
    # the patterns are not negated back in somewhere below
    assert not any(re.match(r"^!(\S*\.pem|\S*\.key|\.env)$", ln) for ln in ignores), ignores
