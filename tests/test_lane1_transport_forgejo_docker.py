"""Lane 1: shared transports, Forgejo fix-lane parity, opt-in Docker isolation.

Covers the five deliverables:
1. fl4write.http_client (NoRedirectHandler / urlopen / bounded_read) and its
   wiring into forges, appauth, executor, exhaustive_fix — monkeypatch seams
   intact.
2. fl4write.git_client (hardened_git_env / guard_git_push / run_subprocess)
   and its wiring into executor._run and exhaustive_fix._git.
3. Forgejo primary parity in executor.py and failure_loop.py, GitHub intact.
4. FL4WRITE_TEST_IMAGE / test_image Docker isolation, failing closed.
5. exhaustive_fix case-insensitive repository/login comparisons.
"""

from __future__ import annotations

import base64
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from fl4write import (appauth, exhaustive_fix as ef, exhaustive_sandbox, executor, failure_loop,
                      forges, git_client, http_client, writeguard)
from fl4write.config import RepoConfig
from fl4write.models import Finding, PullRequest

REPO_ROOT = Path(__file__).resolve().parents[1]
FJ_BASE = "https://git.kyanitelabs.tech/api/v1"
SHA = "a" * 40
IMAGE = "sha256:" + "b" * 64


def _cfg(*, forgejo: bool = False, **extra) -> RepoConfig:
    raw = {
        "repo": "KyaniteLabs/widget",
        "forges": {"primary": {
            "role": "primary",
            "api_base": FJ_BASE if forgejo else "https://api.github.com",
            "token_env": "LANE1_FJ_TOKEN" if forgejo else "GH_TOKEN"}},
        "model": {"endpoint": "http://127.0.0.1:46399/v1/chat/completions", "model": "qwen27"},
        "fix": {"enabled": True, "merge_own_prs": True},
    }
    raw.update(extra)
    return RepoConfig.model_validate(raw)


class _Resp:
    """urlopen-shaped response (context manager + read(n))."""

    def __init__(self, payload: bytes | str = b"", status: int = 200):
        self._body = payload.encode() if isinstance(payload, str) else payload
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._body if n is None or n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


# ───────────────────────── 1. http_client ─────────────────────────────────

class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self):  # noqa: N802
        type(self).hits.append(self.path)
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/landed")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"landed")

    def log_message(self, *a):  # silence
        pass


@pytest.fixture
def redirect_server():
    _RedirectHandler.hits = []
    srv = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()


class TestHttpClient:
    def test_real_redirect_is_refused_and_not_followed(self, redirect_server):
        req = urllib.request.Request(redirect_server + "/start")
        with pytest.raises(urllib.error.HTTPError) as exc:
            http_client.urlopen(req, timeout=5)
        assert exc.value.code == 302
        assert _RedirectHandler.hits == ["/start"]  # /landed never requested

    def test_handler_raises_httperror_with_code(self):
        h = http_client.NoRedirectHandler()
        req = urllib.request.Request("http://x.invalid/a")
        with pytest.raises(urllib.error.HTTPError) as exc:
            h.redirect_request(req, io.BytesIO(b""), 301, "moved", {}, "http://evil/")
        assert exc.value.code == 301

    def test_patched_urllib_urlopen_is_honored(self, monkeypatch):
        seen = {}

        def fake(req, timeout=None):
            seen["timeout"] = timeout
            return _Resp(b"ok")

        monkeypatch.setattr(urllib.request, "urlopen", fake)
        with http_client.urlopen(urllib.request.Request("http://x.invalid"), timeout=7) as r:
            assert r.read() == b"ok"
        assert seen["timeout"] == 7

    def test_module_urlopen_original_selects_the_redirect_opener(self, redirect_server, monkeypatch):
        # a module that captured a DIFFERENT original than the live urlopen is
        # "patched" -> the live callable wins (seam preserved per module)
        sentinel = object()
        calls = []
        monkeypatch.setattr(urllib.request, "urlopen",
                            lambda req, timeout=None: calls.append(timeout) or _Resp(b"live"))
        with http_client.urlopen(urllib.request.Request("http://x.invalid"), timeout=3,
                                 module_urlopen=sentinel) as r:
            assert r.read() == b"live"
        assert calls == [3]

    @pytest.mark.parametrize("payload,limit,ok", [(b"x" * 10, 10, True), (b"x" * 11, 10, False)])
    def test_bounded_read_limit_edges(self, payload, limit, ok):
        if ok:
            assert http_client.bounded_read(_Resp(payload), limit) == payload
        else:
            with pytest.raises(http_client.ResponseTooLarge):
                http_client.bounded_read(_Resp(payload), limit)

    def test_bounded_read_zero_arg_fallback_and_str(self):
        class ZeroArg:
            def read(self):
                return '{"ok": true}'

        assert http_client.bounded_read(ZeroArg(), 100) == b'{"ok": true}'

        class BigZeroArg:
            def read(self):
                return b"y" * 50

        with pytest.raises(http_client.ResponseTooLarge):
            http_client.bounded_read(BigZeroArg(), 10)

    def test_bounded_read_never_buffers_past_limit_plus_one(self):
        sizes = []

        class Spy:
            def read(self, n=-1):
                sizes.append(n)
                return b"z" * min(n, 1000)

        with pytest.raises(http_client.ResponseTooLarge):
            http_client.bounded_read(Spy(), 5)
        assert sizes == [6]

    # wiring -----------------------------------------------------------
    def test_forges_bounded_read_maps_to_forge_error(self, monkeypatch):
        monkeypatch.setattr(forges, "MAX_BODY", 4)
        with pytest.raises(forges.ForgeError, match="exceeds"):
            forges._bounded_read(_Resp(b"12345"), "forgejo", "GET", "/x")
        assert forges._bounded_read(_Resp(b"1234"), "forgejo", "GET", "/x") == b"1234"

    def test_forges_zero_arg_read_still_works(self):
        class ZeroArg:
            def read(self):
                return b"{}"

        assert forges._bounded_read(ZeroArg(), "f", "GET", "/x") == b"{}"

    def test_appauth_bounded_body_overflow_and_zero_arg(self, monkeypatch):
        monkeypatch.setattr(appauth, "_MAX_API_BODY", 4)
        with pytest.raises(RuntimeError, match="exceeds"):
            appauth._bounded_json_body(_Resp(b'{"aaaa":1}'), "token")

        class ZeroArg:
            def read(self):
                return b"[1]"

        assert appauth._bounded_json_body(ZeroArg(), "token") == [1]

    def test_exhaustive_fix_bounded_read_uses_fixerror_and_limit(self):
        assert ef._bounded_read(_Resp(b"abc"), 3) == b"abc"
        with pytest.raises(ef.FixError, match="size limit"):
            ef._bounded_read(_Resp(b"abcd"), 3)

    def test_module_level_urlopen_seams_still_patchable(self, monkeypatch):
        for mod in (forges, appauth, executor, ef):
            assert callable(mod._urlopen)
            sentinel = _Resp(b"{}")
            monkeypatch.setattr(mod, "_urlopen", lambda *a, _s=sentinel, **k: _s)
            assert mod._urlopen(None, timeout=1) is sentinel

    def test_urllib_patch_reaches_every_wired_module(self, monkeypatch):
        calls = []
        monkeypatch.setattr(urllib.request, "urlopen",
                            lambda req, timeout=None: calls.append(timeout) or _Resp(b"{}"))
        req = urllib.request.Request("https://git.kyanitelabs.tech/x")
        forges._urlopen(req, timeout=11)
        appauth._urlopen(req, timeout=12)
        executor._urlopen(req, timeout=13)
        ef._urlopen(req, timeout=14)
        assert calls == [11, 12, 13, 14]

    def test_executor_gh_api_bounds_and_uses_shared_reader(self, monkeypatch):
        monkeypatch.setattr(urllib.request, "urlopen",
                            lambda req, timeout=None: _Resp(b'{"a": 1}'))
        monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **k: None)
        assert executor._gh_api("GET", "/repos/o/r") == {"a": 1}
        monkeypatch.setattr(forges, "MAX_BODY", 3)
        with pytest.raises(forges.ForgeError, match="exceeds"):
            executor._gh_api("GET", "/repos/o/r")

    def test_no_private_redirect_handlers_left(self):
        for name in ("forges", "appauth", "executor", "exhaustive_fix"):
            src = (REPO_ROOT / "fl4write" / f"{name}.py").read_text()
            assert "class _NoRedirect" not in src, name
            assert "http_client" in src, name


# ───────────────────────── 2. git_client ──────────────────────────────────

@pytest.fixture
def quiet_guard(monkeypatch):
    monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **k: None)


class TestGitClient:
    def test_hardened_env_blocks_global_system_config(self):
        env = git_client.hardened_git_env()
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_CONFIG_SYSTEM"] == os.devnull
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["HOME"] and "PATH" in env

    def test_extra_layers_last_but_base_hardening_wins_over_base(self):
        env = git_client.hardened_git_env({"GIT_ASKPASS": "/x"},
                                          base={"HOME": "/tmp/h", "GIT_CONFIG_GLOBAL": "/evil"})
        assert env["GIT_ASKPASS"] == "/x"
        assert env["HOME"] == "/tmp/h"
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull  # hostile base cannot win

    def test_base_none_vs_explicit_base(self):
        assert "LANG" in git_client.hardened_git_env()
        assert "LANG" not in git_client.hardened_git_env(base={"PATH": "/bin"})

    def test_guard_blocks_outsider_push_before_any_subprocess(self, quiet_guard, monkeypatch, tmp_path):
        calls = []
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))
        with pytest.raises(writeguard.OutOfBoundsWrite):
            git_client.guard_git_push(
                ["git", "push", "https://github.com/outsider/repo.git", "HEAD:refs/heads/x"],
                tmp_path, {}, caller="t")
        assert calls == []

    def test_guard_passes_allowlisted_push_and_ignores_non_push(self, quiet_guard, tmp_path):
        git_client.guard_git_push(
            ["git", "push", "https://github.com/KyaniteLabs/widget.git", "HEAD:x"], tmp_path, {})
        git_client.guard_git_push(["git", "status"], tmp_path, {})
        git_client.guard_git_push(["ls", "push"], tmp_path, {})
        git_client.guard_git_push([], tmp_path, {})

    def test_guard_skips_leading_value_options(self, quiet_guard, tmp_path):
        with pytest.raises(writeguard.OutOfBoundsWrite):
            git_client.guard_git_push(
                ["git", "-c", "a=b", "-C", str(tmp_path), "push", "--force",
                 "https://github.com/evil/x.git", "HEAD:x"], tmp_path, {})

    def test_guard_resolves_named_remote(self, quiet_guard, tmp_path):
        env = git_client.hardened_git_env()
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, env=env, check=True)
        subprocess.run(["git", "remote", "add", "origin", "https://github.com/evil/x.git"],
                       cwd=tmp_path, env=env, check=True)
        with pytest.raises(writeguard.OutOfBoundsWrite):
            git_client.guard_git_push(["git", "push", "origin", "HEAD:x"], tmp_path, env)

    def test_forgejo_org_push_url_is_allowed(self, quiet_guard, tmp_path):
        git_client.guard_git_push(
            ["git", "push", "https://git.kyanitelabs.tech/KyaniteLabs/widget.git", "HEAD:x"],
            tmp_path, {})

    def test_run_subprocess_plain_and_bytes(self, tmp_path):
        r = git_client.run_subprocess(["printf", "hi"], cwd=tmp_path)
        assert (r.returncode, r.stdout) == (0, "hi")
        rb = git_client.run_subprocess(["printf", "hi"], new_session=True, text=False)
        assert rb.stdout == b"hi"

    @staticmethod
    def _pid_dead_or_zombie(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        # Inside containers whose PID 1 does not reap reparented children (e.g.
        # Forgejo act_runner job containers), a SIGKILLed grandchild remains in
        # the process table as State: Z (zombie) where os.kill(pid, 0) still
        # returns 0. Treat a zombie entry as killed.
        try:
            status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return True
        return any(
            line.startswith("State:") and line.split(":", 1)[1].lstrip().startswith("Z")
            for line in status.splitlines()
        )

    def test_run_subprocess_new_session_kills_group_daemons(self, tmp_path):
        pidfile = tmp_path / "pid"
        # a backgrounded daemon holding the pipes — the exact "outlives the suite" class
        script = f"sleep 60 & echo $! > {pidfile}; wait"
        t0 = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            git_client.run_subprocess(["sh", "-c", script], timeout=1, new_session=True)
        assert time.monotonic() - t0 < 25
        pid = int(pidfile.read_text())
        for _ in range(50):
            if self._pid_dead_or_zombie(pid):
                break
            time.sleep(0.1)
        else:
            os.kill(pid, 9)
            pytest.fail("group daemon survived the SIGKILL sweep")

    def test_run_subprocess_kills_survivors_after_normal_exit(self, tmp_path):
        pidfile = tmp_path / "pid"
        # daemon detaches its stdio so the leader can exit cleanly first
        script = f"sleep 60 >/dev/null 2>&1 & echo $! > {pidfile}"
        r = git_client.run_subprocess(["sh", "-c", script], timeout=10, new_session=True)
        assert r.returncode == 0
        pid = int(pidfile.read_text())
        for _ in range(50):
            if self._pid_dead_or_zombie(pid):
                return
            time.sleep(0.1)
        os.kill(pid, 9)
        pytest.fail("post-exit straggler not killed")

    def test_kill_group_none_and_gone_are_noops(self):
        git_client.kill_group(None)
        git_client.kill_group(2 ** 22 + 12345)

    # wiring -----------------------------------------------------------
    def test_executor_run_still_guards_pushes_and_is_patchable(self, quiet_guard, monkeypatch, tmp_path):
        calls = []
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))
        with pytest.raises(writeguard.OutOfBoundsWrite):
            executor._run(["git", "push", "https://github.com/outsider/repo.git", "HEAD:x"],
                          cwd=tmp_path)
        assert calls == []
        monkeypatch.setattr(executor, "_run", lambda cmd, **kw: "patched")
        assert executor._run(["x"]) == "patched"

    def test_executor_git_hardened_env_delegates(self):
        env = executor._git_hardened_env({"HOME": "/tmp/h", "PATH": "/bin"})
        assert env["GIT_CONFIG_GLOBAL"] == "/dev/null" and env["HOME"] == "/tmp/h"
        assert "LANG" not in env  # executor passes ITS env; no injected defaults

    def test_executor_run_new_session_roundtrip(self, tmp_path):
        r = executor._run(["printf", "x"], cwd=tmp_path, new_session=True)
        assert r.stdout == "x"

    def test_exhaustive_git_blocks_outsider_push_and_keeps_args0_push(self, quiet_guard, monkeypatch, tmp_path):
        calls = []
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))
        with pytest.raises(writeguard.OutOfBoundsWrite):
            ef._git(["push", "https://github.com/evil/repo.git", "HEAD:refs/heads/x"], cwd=tmp_path)
        assert calls == []

    def test_exhaustive_git_runs_real_git_text_and_z_modes(self, tmp_path):
        ef._git(["init", "-q", "-b", "main"], cwd=tmp_path)
        (tmp_path / "a b.txt").write_text("x")
        ef._git(["add", "--", "a b.txt"], cwd=tmp_path)
        assert ef._git(["ls-files"], cwd=tmp_path) == "a b.txt"
        assert ef._git(["ls-files", "-z"], cwd=tmp_path) == "a b.txt\0"
        with pytest.raises(ef.FixError, match="git rev-parse failed"):
            ef._git(["rev-parse", "--verify", "nope^{commit}"], cwd=tmp_path)

    def test_exhaustive_git_timeout_surfaces_subprocess_error(self, monkeypatch, tmp_path):
        def boom(*a, **k):
            raise subprocess.TimeoutExpired("git", 1)

        monkeypatch.setattr(git_client, "run_subprocess", boom)
        with pytest.raises(subprocess.SubprocessError):
            ef._git(["status"], cwd=tmp_path)

    def test_exhaustive_git_env_is_hardened_and_extra_wins(self, monkeypatch, tmp_path):
        seen = {}

        def spy(cmd, cwd=None, timeout=120, env=None, new_session=False, text=True):
            seen.update(env)
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

        monkeypatch.setattr(git_client, "run_subprocess", spy)
        assert ef._git(["status"], cwd=tmp_path, env={"GIT_ASKPASS": "/h"}) == "ok"
        assert seen["GIT_ASKPASS"] == "/h"
        assert seen["GIT_CONFIG_GLOBAL"] == os.devnull


# ───────────────── 3. Forgejo parity: executor + failure_loop ─────────────

class _Net:
    """Programmable fake forge behind executor._urlopen."""

    def __init__(self, routes):
        self.routes = routes  # list[(method, substring, handler|payload)]
        self.requests: list[tuple[str, str, dict | None, dict]] = []

    def __call__(self, req, timeout=30):
        data = json.loads(req.data) if req.data else None
        path = req.full_url.split("/api/v1", 1)[-1] if "/api/v1" in req.full_url \
            else req.full_url.split("api.github.com", 1)[-1]
        self.requests.append((req.get_method(), path, data, dict(req.header_items())))
        for method, frag, payload in self.routes:
            if method == req.get_method() and frag in path:
                out = payload(path, data) if callable(payload) else payload
                if isinstance(out, (bytes, str)):
                    return _Resp(out)
                return _Resp(json.dumps(out))
        raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)

    def paths(self, method=None):
        return [p for m, p, _d, _h in self.requests if method in (None, m)]


@pytest.fixture
def fj_env(monkeypatch):
    monkeypatch.setenv("LANE1_FJ_TOKEN", "fj-secret-token")
    monkeypatch.delenv("CODESITTER_GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **k: None)


class TestPrimaryBinding:
    def test_binding_selection(self):
        fj = executor._primary_forge_binding(_cfg(forgejo=True))
        assert fj.api_base == FJ_BASE and not executor._binding_is_github(fj)
        gh = executor._primary_forge_binding(_cfg())
        assert executor._binding_is_github(gh)

    def test_binding_defaults_to_github_when_unreadable(self):
        assert executor._primary_forge_binding(SimpleNamespace()) is None
        assert executor._primary_forge_binding(SimpleNamespace(forges=None)) is None
        assert executor._binding_is_github(None) is True

    def test_primary_picked_over_mirror(self):
        cfg = _cfg(forgejo=True, forges={
            "gh": {"role": "mirror", "api_base": "https://api.github.com", "token_env": "GH_TOKEN"},
            "fj": {"role": "primary", "api_base": FJ_BASE, "token_env": "LANE1_FJ_TOKEN"}})
        assert executor._primary_forge_binding(cfg).api_base == FJ_BASE

    def test_remote_url_and_token(self, fj_env, monkeypatch):
        fj = executor._primary_forge_binding(_cfg(forgejo=True))
        assert executor._remote_url(fj, "KyaniteLabs/widget") == \
            "https://git.kyanitelabs.tech/KyaniteLabs/widget.git"
        assert executor._remote_url(None, "o/r") == "https://github.com/o/r.git"
        assert executor._forge_token(fj) == "fj-secret-token"
        monkeypatch.setenv("CODESITTER_GITHUB_TOKEN", "gh-tok")
        assert executor._forge_token(None) == "gh-tok"
        assert executor._list_page_params(fj) == ("limit", 50)
        assert executor._list_page_params(None) == ("per_page", 100)

    def test_call_api_github_keeps_gh_api_arity(self, monkeypatch):
        seen = []
        monkeypatch.setattr(executor, "_gh_api", lambda *a: seen.append(a) or {})
        executor._call_api(None, "GET", "/x")
        executor._call_api(None, "POST", "/x", {"k": 1})
        assert seen == [("GET", "/x"), ("POST", "/x", {"k": 1})]

    def test_forge_api_uses_binding_token_and_guard(self, fj_env, monkeypatch):
        net = _Net([("GET", "/repos/KyaniteLabs/widget", {"default_branch": "trunk"})])
        monkeypatch.setattr(executor, "_urlopen", net)
        fj = executor._primary_forge_binding(_cfg(forgejo=True))
        assert executor._default_branch("KyaniteLabs/widget", binding=fj) == "trunk"
        assert net.requests[0][3]["Authorization"] == "token fj-secret-token"
        # out-of-bounds mutation never builds a request
        with pytest.raises(writeguard.OutOfBoundsWrite):
            executor._forge_api(fj, "POST", "/repos/outsider/x/pulls", {})
        assert len(net.requests) == 1

    def test_forge_api_empty_body_and_non_json(self, fj_env, monkeypatch):
        fj = executor._primary_forge_binding(_cfg(forgejo=True))
        monkeypatch.setattr(executor, "_urlopen", lambda req, timeout=30: _Resp(b""))
        assert executor._forge_api(fj, "GET", "/repos/KyaniteLabs/widget") == {}
        monkeypatch.setattr(executor, "_urlopen", lambda req, timeout=30: _Resp(b"<html>"))
        with pytest.raises(forges.ForgeError, match="non-JSON"):
            executor._forge_api(fj, "GET", "/repos/KyaniteLabs/widget")

    def test_forge_api_oversize_is_forge_error(self, fj_env, monkeypatch):
        fj = executor._primary_forge_binding(_cfg(forgejo=True))
        monkeypatch.setattr(forges, "MAX_BODY", 2)
        monkeypatch.setattr(executor, "_urlopen", lambda req, timeout=30: _Resp(b"[1,2,3]"))
        with pytest.raises(forges.ForgeError, match="exceeds"):
            executor._forge_api(fj, "GET", "/repos/KyaniteLabs/widget")


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


class TestForgejoExecutor:
    def test_get_file_content_forgejo_paths_and_github_untouched(self, fj_env, monkeypatch):
        net = _Net([("GET", "/contents/", {"encoding": "base64", "content": _b64("x = 1\n")})])
        monkeypatch.setattr(executor, "_urlopen", net)
        monkeypatch.setattr(executor, "_gh_api", lambda *a: pytest.fail("GitHub seam used"))
        fj = executor._primary_forge_binding(_cfg(forgejo=True))
        assert executor._get_file_content("KyaniteLabs/widget", "src/a b.py", SHA, binding=fj) == "x = 1\n"
        assert net.paths() == [f"/repos/KyaniteLabs/widget/contents/src%2Fa%20b.py?ref={SHA}"]

    def test_get_file_content_github_default_uses_gh_api(self, monkeypatch):
        seen = []
        monkeypatch.setattr(executor, "_gh_api",
                            lambda m, p: seen.append((m, p)) or
                            {"encoding": "base64", "content": _b64("y")})
        assert executor._get_file_content("o/r", "a.py", "ref") == "y"
        assert seen == [("GET", "/repos/o/r/contents/a.py?ref=ref")]

    def test_ci_green_forgejo_statuses(self, fj_env, monkeypatch):
        def run(rows):
            monkeypatch.setattr(executor, "_urlopen",
                                _Net([("GET", "/statuses", rows)]))
            return executor._commit_ci_green(_cfg(forgejo=True), SHA, 3)

        ok = {"id": 1, "context": "ci/a", "status": "success"}
        assert run([ok, {"id": 2, "context": "ci/b", "status": "success"}]) is True
        assert run([]) is False  # vacuous
        assert run([ok, {"id": 2, "context": "ci/b", "status": "pending"}]) is False
        assert run([ok, {"id": 2, "context": "ci/b", "status": "failure"}]) is False
        # latest status per context wins (a later success clears an earlier failure)
        assert run([{"id": 1, "context": "ci/a", "status": "failure"},
                    {"id": 5, "context": "ci/a", "status": "success"}]) is True
        assert run([{"id": 9, "context": "ci/a", "status": "success"},
                    {"id": 10, "context": "ci/a", "status": "failure"}]) is False
        assert run({"not": "a list"}) is False
        assert run([{"id": True, "context": "c", "status": "success"}]) is False
        assert run(["junk"]) is False

    def test_ci_green_forgejo_deadline_and_cap(self, fj_env, monkeypatch):
        monkeypatch.setattr(executor, "_urlopen", lambda *a, **k: pytest.fail("no API past deadline"))
        assert executor._commit_ci_green(_cfg(forgejo=True), SHA, 1,
                                         deadline=time.monotonic() - 1) is None
        full = [{"id": i, "context": f"c{i}", "status": "success"} for i in range(50)]
        monkeypatch.setattr(executor, "_urlopen", lambda *a, **k: _Resp(json.dumps(full)))
        # every page full -> >20 pages -> capped evidence is NOT green
        assert executor._commit_ci_green(_cfg(forgejo=True), SHA, 1) is False

    def test_ci_green_github_uses_check_runs_not_statuses_list(self, monkeypatch):
        paths = []

        def fake(method, path, data=None):
            paths.append(path)
            if "check-runs" in path:
                return {"check_runs": [{"status": "completed", "conclusion": "success"}]}
            return {"state": "success"}

        monkeypatch.setattr(executor, "_gh_api", fake)
        assert executor._commit_ci_green(_cfg(), SHA, 1) is True
        assert any("check-runs" in p for p in paths) and not any("/statuses" in p for p in paths)

    def test_pr_changed_files_forgejo_pagination(self, fj_env, monkeypatch):
        page1 = [{"filename": f"f{i}.py"} for i in range(50)]
        page2 = [{"filename": "last.py"}]

        def handler(path, data):
            return page1 if "page=1" in path else page2

        net = _Net([("GET", "/pulls/4/files", handler)])
        monkeypatch.setattr(executor, "_urlopen", net)
        fj = executor._primary_forge_binding(_cfg(forgejo=True))
        files = executor._pr_changed_files("KyaniteLabs/widget", 4, binding=fj)
        assert len(files) == 51
        assert net.paths() == ["/repos/KyaniteLabs/widget/pulls/4/files?limit=50&page=1",
                               "/repos/KyaniteLabs/widget/pulls/4/files?limit=50&page=2"]

    def test_pr_changed_files_github_default_params(self, monkeypatch):
        seen = []
        monkeypatch.setattr(executor, "_gh_api", lambda m, p: seen.append(p) or [])
        assert executor._pr_changed_files("o/r", 4) == []
        assert seen == ["/repos/o/r/pulls/4/files?per_page=100&page=1"]

    def test_open_issue_forgejo_and_github(self, fj_env, monkeypatch):
        net = _Net([("POST", "/issues", {"number": 12})])
        monkeypatch.setattr(executor, "_urlopen", net)
        assert executor.open_issue("KyaniteLabs/widget", "t", "b", config=_cfg(forgejo=True)) == 12
        assert net.requests[0][1] == "/repos/KyaniteLabs/widget/issues"
        assert net.requests[0][2] == {"title": "t", "body": "b"}
        seen = []
        monkeypatch.setattr(executor, "_gh_api", lambda m, p, d=None: seen.append((m, p)) or {"number": 3})
        assert executor.open_issue("KyaniteLabs/widget", "t", "b") == 3
        assert seen == [("POST", "/repos/KyaniteLabs/widget/issues")]
        monkeypatch.setattr(executor, "_gh_api", lambda m, p, d=None: {"number": True})
        with pytest.raises(forges.ForgeError):
            executor.open_issue("KyaniteLabs/widget", "t", "b")

    # merge scan -----------------------------------------------------------
    def _merge_net(self, *, merged_after: bool = True, merge_sha="c" * 40, head_after=SHA,
                   status="success", author="fl4write[bot]", files=("README.md",)):
        pr_row = {"number": 7, "user": {"login": author},
                  "head": {"ref": "fl4write/fix-7-abc", "sha": SHA,
                           "repo": {"full_name": "KyaniteLabs/widget"}}}
        state = {"merged": False}

        def merge(path, data):
            state["merged"] = merged_after
            return b""  # Forgejo answers an empty 200

        def readback(path, data):
            return {"merged": state["merged"], "merge_commit_sha": merge_sha,
                    "head": {"sha": head_after}}

        return _Net([
            ("GET", "/pulls?state=open", [pr_row]),
            ("GET", "/commits/", [{"id": 1, "context": "ci/a", "status": status}]),
            ("GET", "/pulls/7/files", [{"filename": f} for f in files]),
            ("POST", "/pulls/7/merge", merge),
            ("GET", "/pulls/7", readback),
        ])

    @pytest.fixture
    def policy(self, tmp_path, monkeypatch):
        p = tmp_path / "protected.json"
        p.write_text(json.dumps({"protected_paths": ["fl4write/executor.py"]}))
        monkeypatch.setenv("FL4WRITE_PROTECTED_PATHS", str(p))

    def test_forgejo_merge_squash_head_commit_and_readback(self, fj_env, policy, monkeypatch):
        net = self._merge_net()
        monkeypatch.setattr(executor, "_urlopen", net)
        monkeypatch.setattr(executor, "_gh_api", lambda *a: pytest.fail("GitHub seam used"))
        out = executor.check_and_merge_own_prs(_cfg(forgejo=True), "fl4write[bot]")
        assert out == [{"pr": 7, "status": "merged"}]
        merge_req = [r for r in net.requests if r[0] == "POST"][0]
        assert merge_req[1] == "/repos/KyaniteLabs/widget/pulls/7/merge"
        assert merge_req[2] == {"Do": "squash", "head_commit_id": SHA}
        assert merge_req[3]["Authorization"] == "token fj-secret-token"
        # readback happens AFTER the POST
        methods = [(m, p.split("?")[0]) for m, p, _d, _h in net.requests]
        assert methods.index(("POST", "/repos/KyaniteLabs/widget/pulls/7/merge")) < \
            len(methods) - 1 and methods[-1] == ("GET", "/repos/KyaniteLabs/widget/pulls/7")
        assert "limit=50" in net.paths("GET")[0]

    @pytest.mark.parametrize("kw", [
        dict(merged_after=False),            # POST 200 but PR not merged
        dict(head_after="d" * 40),           # head moved under us
        dict(merge_sha=""),                  # no real merge commit
        dict(merge_sha=None),
    ])
    def test_forgejo_merge_not_reported_without_readback_proof(self, fj_env, policy, monkeypatch, kw):
        monkeypatch.setattr(executor, "_urlopen", self._merge_net(**kw))
        assert executor.check_and_merge_own_prs(_cfg(forgejo=True), "fl4write[bot]") == []

    def test_forgejo_merge_blocked_when_ci_not_green_or_not_own_or_protected(self, fj_env, policy, monkeypatch):
        for kw in (dict(status="pending"), dict(status="failure"),
                   dict(author="someone-else"), dict(files=("fl4write/executor.py",))):
            net = self._merge_net(**kw)
            monkeypatch.setattr(executor, "_urlopen", net)
            monkeypatch.setattr(writeguard.telemetry, "emit", lambda *a, **k: None)
            try:
                out = executor.check_and_merge_own_prs(_cfg(forgejo=True), "fl4write[bot]")
            except Exception:  # custody telemetry may refuse on a plain sink
                out = []
            assert out == [], kw
            assert not [r for r in net.requests if r[0] == "POST"], kw

    def test_forgejo_merge_rejects_fork_head(self, fj_env, policy, monkeypatch):
        net = self._merge_net()
        row = net.routes[0][2]
        row[0]["head"]["repo"]["full_name"] = "someone/widget"
        monkeypatch.setattr(executor, "_urlopen", net)
        assert executor.check_and_merge_own_prs(_cfg(forgejo=True), "fl4write[bot]") == []

    def test_github_merge_unchanged_put_with_head_precondition(self, policy, monkeypatch):
        pr_row = {"number": 7, "user": {"login": "fl4write[bot]"},
                  "head": {"ref": "fl4write/fix-7", "sha": SHA,
                           "repo": {"full_name": "KyaniteLabs/widget"}}}
        calls = []

        def fake(method, path, data=None):
            calls.append((method, path, data))
            if path.startswith("/repos/KyaniteLabs/widget/pulls?state=open"):
                return [pr_row]
            if "check-runs" in path:
                return {"check_runs": [{"status": "completed", "conclusion": "success"}]}
            if path.endswith("/status"):
                return {"state": "success"}
            if path.endswith("/files?per_page=100&page=1"):
                return [{"filename": "README.md"}]
            if method == "PUT":
                return {"merged": True, "sha": "c" * 40}
            raise AssertionError(path)

        monkeypatch.setattr(executor, "_gh_api", fake)
        assert executor.check_and_merge_own_prs(_cfg(), "fl4write[bot]") == [{"pr": 7, "status": "merged"}]
        put = [c for c in calls if c[0] == "PUT"][0]
        assert put[1] == "/repos/KyaniteLabs/widget/pulls/7/merge"
        assert put[2] == {"merge_method": "squash", "sha": SHA}
        assert calls[0][1].endswith("pulls?state=open&per_page=100&page=1")

    def test_pinned_source_string_survives(self):
        src = "".join(p.read_text() for p in sorted((REPO_ROOT / "fl4write").glob("executor*.py")))
        assert '"sha": pr_data["head"]["sha"]' in src
        assert "_primary_forge_binding" in src

    def test_forgejo_merge_pagination_uses_limit_50(self, fj_env, policy, monkeypatch):
        pages = []

        def listing(path, data):
            pages.append(path)
            return [] if "page=2" in path else \
                [{"number": 100 + i, "user": {"login": "x"}, "head": "bad"} for i in range(50)]

        monkeypatch.setattr(executor, "_urlopen", _Net([("GET", "/pulls?state=open", listing)]))
        assert executor.check_and_merge_own_prs(_cfg(forgejo=True), "fl4write[bot]") == []
        assert len(pages) == 2 and "limit=50&page=1" in pages[0]


class TestForgejoAttemptFix:
    def _run_attempt(self, monkeypatch, cfg, tmp_path):
        git_calls: list[tuple[list[str], dict]] = []

        def fake_run(cmd, cwd=None, timeout=120, env=None, new_session=False):
            git_calls.append((list(cmd), dict(env or {})))
            return subprocess.CompletedProcess(cmd, 0, SHA, "")

        tokens = []
        monkeypatch.setattr(executor, "_run", fake_run)
        monkeypatch.setattr(executor, "_push_token_env",
                            lambda wd, tok: tokens.append(tok) or {"GIT_ASKPASS": "x"})
        monkeypatch.setattr(executor, "_run_tests", lambda d, c: True)
        monkeypatch.setattr(executor, "_call_model",
                            lambda route, prompt, system=None, **k: json.dumps({"fixed_content": "fixed\n"}))
        api = []
        monkeypatch.setattr(executor, "_get_file_content",
                            lambda *a, **k: api.append(("get_file", a, k)) or "orig\n")
        monkeypatch.setattr(executor, "_forge_api",
                            lambda b, m, p, d=None: api.append((m, p, d)) or
                            ({"default_branch": "trunk"} if m == "GET" else
                             {"number": 9, "html_url": "https://git.kyanitelabs.tech/KyaniteLabs/widget/pulls/9"}))
        monkeypatch.setattr(executor, "_gh_api", lambda *a: pytest.fail("GitHub seam used"))
        pr = PullRequest(forge="forgejo", number=5, repo="KyaniteLabs/widget", head_sha=SHA,
                         title="t", author="someone", is_bot_author=False)
        finding = Finding(rule_id="bug", severity="Major", path="a.py", line=1, message="m")
        return executor.attempt_fix(pr, finding, cfg, depth_used=0), git_calls, tokens, api

    def test_attempt_fix_runs_on_forgejo_primary(self, fj_env, monkeypatch, tmp_path):
        result, git_calls, tokens, api = self._run_attempt(monkeypatch, _cfg(forgejo=True), tmp_path)
        assert result["status"] == "pr_opened", result
        url = "https://git.kyanitelabs.tech/KyaniteLabs/widget.git"
        fetch = [c for c, _ in git_calls if c[:2] == ["git", "fetch"]][0]
        assert url in fetch and SHA in fetch
        pushes = [c for c, _ in git_calls if c[:2] == ["git", "push"]]
        assert pushes and all(url in c for c in pushes)
        assert all(t == "fj-secret-token" for t in tokens) and tokens
        get_file = [a for a in api if a[0] == "get_file"][0]
        assert get_file[2]["binding"].api_base == FJ_BASE
        post = [a for a in api if a[0] == "POST"][0]
        assert post[1] == "/repos/KyaniteLabs/widget/pulls"
        assert post[2]["base"] == "trunk"  # Forgejo default branch, not "main"

    def test_attempt_fix_github_primary_keeps_legacy_call_shapes(self, monkeypatch, tmp_path):
        monkeypatch.setenv("CODESITTER_GITHUB_TOKEN", "gh-tok")
        git_calls = []
        monkeypatch.setattr(executor, "_run", lambda cmd, cwd=None, timeout=120, env=None, new_session=False:
                            git_calls.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, SHA, ""))
        monkeypatch.setattr(executor, "_push_token_env", lambda wd, tok: {"GIT_ASKPASS": "x", "t": tok})
        monkeypatch.setattr(executor, "_run_tests", lambda d, c: True)
        monkeypatch.setattr(executor, "_call_model",
                            lambda *a, **k: json.dumps({"fixed_content": "fixed\n"}))
        monkeypatch.setattr(executor, "_get_file_content", lambda r, p, ref: "orig\n")  # 3 args only
        seen = []
        monkeypatch.setattr(executor, "_gh_api",
                            lambda m, p, d=None: seen.append((m, p)) or
                            ({"default_branch": "main"} if m == "GET" else
                             {"number": 9, "html_url": "https://github.com/KyaniteLabs/widget/pull/9"}))
        pr = PullRequest(forge="github", number=5, repo="KyaniteLabs/widget", head_sha=SHA,
                         title="t", author="someone", is_bot_author=False)
        finding = Finding(rule_id="bug", severity="Major", path="a.py", line=1, message="m")
        out = executor.attempt_fix(pr, finding, _cfg(), depth_used=0)
        assert out["status"] == "pr_opened"
        assert ("GET", "/repos/KyaniteLabs/widget") in seen
        assert any(c[:2] == ["git", "fetch"] and "https://github.com/KyaniteLabs/widget.git" in c
                   for c in git_calls)


class TestForgejoFailureLoop:
    def test_commit_and_push_uses_forgejo_remote_and_token(self, fj_env, monkeypatch, tmp_path):
        recorded = []
        tokens = []

        def fake_run(cmd, cwd=None, timeout=120, env=None, new_session=False):
            recorded.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, SHA + "\n", "")

        import fl4write.executor as ex
        monkeypatch.setattr(ex, "_run", fake_run)
        monkeypatch.setattr(ex, "_push_token_env",
                            lambda wd, tok: tokens.append(tok) or {"GIT_ASKPASS": "x"})
        sha = failure_loop._commit_and_push(tmp_path, ["a.py"], repo="KyaniteLabs/widget",
                                            branch="fl4write/ev", message="m",
                                            config=_cfg(forgejo=True))
        assert sha == SHA
        push = [c for c in recorded if c[:2] == ["git", "push"]][0]
        assert "https://git.kyanitelabs.tech/KyaniteLabs/widget.git" in push
        assert tokens == ["fj-secret-token"]

    def test_commit_and_push_forgejo_missing_token_names_binding_env(self, fj_env, monkeypatch, tmp_path):
        monkeypatch.delenv("LANE1_FJ_TOKEN")
        with pytest.raises(RuntimeError, match="LANE1_FJ_TOKEN"):
            failure_loop._commit_and_push(tmp_path, ["a.py"], repo="KyaniteLabs/widget",
                                          branch="b", message="m", config=_cfg(forgejo=True))

    def test_commit_and_push_forgejo_outsider_refused(self, fj_env, tmp_path):
        with pytest.raises(writeguard.OutOfBoundsWrite):
            failure_loop._commit_and_push(tmp_path, ["a.py"], repo="outsider/widget",
                                          branch="b", message="m", config=_cfg(forgejo=True))

    def test_commit_and_push_default_is_github(self, monkeypatch, tmp_path):
        monkeypatch.delenv("CODESITTER_GITHUB_TOKEN", raising=False)
        with pytest.raises(RuntimeError, match="CODESITTER_GITHUB_TOKEN"):
            failure_loop._commit_and_push(tmp_path, ["a.py"], repo="KyaniteLabs/widget",
                                          branch="b", message="m")

    @pytest.mark.parametrize("forgejo,name", [(True, "forgejo"), (False, "github")])
    def test_open_fix_pr_names_the_primary_forge(self, monkeypatch, forgejo, name):
        seen = {}
        monkeypatch.setattr(executor, "attempt_fix",
                            lambda pr, finding, config, base=None, **k:
                            seen.update(forge=pr.forge, repo=pr.repo) or {"status": "pr_opened"})
        event = failure_loop.FailureEvent(
            event_id="0123456789abcdef",
            ts="2026-01-01T00:00:00Z",  # time-rot-safe: static event fixture timestamp, never compared against now()
            kind="test_failure",
            repo="KyaniteLabs/widget", head_sha=SHA, cmd="pytest",
            node_id="tests/test_x.py::test_a", output=["FAILED"])
        out = failure_loop.open_fix_pr(event, _cfg(forgejo=forgejo))
        assert out["status"] == "pr_opened" and seen["forge"] == name

    def test_run_loop_forwards_config_to_push(self, monkeypatch, tmp_path):
        got = {}
        monkeypatch.setattr(failure_loop, "run_command", lambda *a, **k: (1, "FAILED tests/test_x.py::t"))
        monkeypatch.setattr(failure_loop, "_commit_and_push",
                            lambda *a, **kw: got.update(kw) or SHA)
        monkeypatch.setattr(failure_loop, "open_fix_pr",
                            lambda *a, **kw: {"status": "pr_opened"})
        monkeypatch.setattr(failure_loop.telemetry, "emit", lambda *a, **kw: None)
        cfg = _cfg(forgejo=True)
        failure_loop.run_loop(repo="KyaniteLabs/widget", head_sha=SHA, cmd="pytest",
                              workdir=tmp_path, config=cfg, push=True)
        assert got["config"] is cfg


# ───────────────────── 4. opt-in Docker isolation ─────────────────────────

def _junit_xml(tests=2, failures=0, errors=0, skipped=0, cases="") -> str:
    return (f'<testsuites><testsuite name="p" tests="{tests}" failures="{failures}" '
            f'errors="{errors}" skipped="{skipped}">{cases}</testsuite></testsuites>')


class TestDockerIsolationExecutor:
    def _cfg(self, **kw):
        return _cfg(test_cmd="python3 -m pytest tests/ -q", **kw)

    def test_unset_keeps_process_sandbox_and_legacy_call_shape(self, monkeypatch, tmp_path):
        monkeypatch.delenv("FL4WRITE_TEST_IMAGE", raising=False)
        captured = {}

        def fake_evidence(argv, cwd, timeout, env, junit, **kw):
            captured.update(kw=kw)
            return True, None

        monkeypatch.setattr(executor, "_pytest_evidence", fake_evidence)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: pytest.fail("Docker used while unset"))
        assert executor._run_tests(tmp_path, self._cfg()) is True
        assert captured["kw"] == {}

    def test_blank_env_counts_as_unset(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", "   ")
        monkeypatch.setattr(executor, "_pytest_evidence", lambda *a, **k: (True, None) if not k else pytest.fail())
        assert executor._run_tests(tmp_path, self._cfg()) is True

    @pytest.mark.parametrize("via_env", [True, False])
    def test_image_routes_through_run_isolated(self, monkeypatch, tmp_path, via_env):
        seen = {}

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.update(command=list(command), tree=tree, image=image, timeout=timeout)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run while isolated"))
        if via_env:
            monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
            assert executor._run_tests(tmp_path, self._cfg()) is True
        else:
            monkeypatch.delenv("FL4WRITE_TEST_IMAGE", raising=False)
            assert executor._run_tests(tmp_path, self._cfg(), test_image=IMAGE) is True
        assert seen["image"] == IMAGE and seen["tree"] == tmp_path
        cmd = seen["command"]
        assert cmd.count("{junit}") == 1 and cmd[cmd.index("--junitxml") + 1] == "{junit}"

    def test_explicit_argument_beats_env(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", "sha256:" + "c" * 64)
        seen = []

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.append(image)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        assert executor._run_tests(tmp_path, self._cfg(), test_image=IMAGE) is True
        assert seen == [IMAGE]

    def test_configured_junit_options_are_stripped_in_isolation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        seen = {}

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen["cmd"] = list(command)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        cfg = _cfg(test_cmd="pytest --junitxml=evil.xml tests/ -q")
        assert executor._run_tests(tmp_path, cfg) is True
        assert not any("evil" in a for a in seen["cmd"]) and seen["cmd"].count("{junit}") == 1

    def test_unavailable_runtime_fails_closed_without_host_fallback(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)

        def unavailable(*a, **k):
            raise exhaustive_sandbox.SandboxUnavailable("no docker")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", unavailable)
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("fell back to the host"))
        assert executor._run_tests(tmp_path, self._cfg()) is False

    def test_invalid_image_fails_closed_with_the_real_sandbox_validation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", "python:3.12")  # mutable tag, not sha256
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("fell back to the host"))
        monkeypatch.setattr(exhaustive_sandbox, "_docker",
                            lambda *a, **k: pytest.fail("docker reached with an invalid image"))
        assert executor._run_tests(tmp_path, self._cfg()) is False

    def test_failing_junit_or_nonzero_rc_is_red(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        for rc, xml in ((0, _junit_xml(failures=1)), (1, _junit_xml()),
                        (0, _junit_xml(tests=2, skipped=2)), (0, None)):
            def fake_isolated(command, tree, evidence, timeout, image, _rc=rc, _xml=xml, **kw):
                if _xml is not None:
                    evidence.write_text(_xml)
                return subprocess.CompletedProcess(command, _rc, "", "")

            monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
            assert executor._run_tests(tmp_path, self._cfg()) is False, (rc, xml)

    def test_cleanup_pending_keeps_the_verdict(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)

        def pending(command, tree, evidence, timeout, image, **kw):
            evidence.write_text(_junit_xml())
            raise exhaustive_sandbox.SandboxCleanupPending(
                "cleanup unresolved", subprocess.CompletedProcess(command, 0, "", ""))

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", pending)
        assert executor._run_tests(tmp_path, self._cfg()) is True

    def test_non_pytest_still_fails_closed_under_isolation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: pytest.fail("non-pytest has no evidence mapping"))
        assert executor._run_tests(tmp_path, _cfg(test_cmd="make test")) is False

    def test_attempt_fix_test_gate_honors_env_image(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: (_ for _ in ()).throw(
                                exhaustive_sandbox.SandboxUnavailable("down")))
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host"))
        assert executor._run_tests(tmp_path, _cfg()) is False  # default pytest cmd


class TestDockerIsolationFailureLoop:
    CMD = "python3 -m pytest tests/test_x.py -q --tb=line"

    def test_unset_uses_process_sandbox(self, monkeypatch, tmp_path):
        monkeypatch.delenv("FL4WRITE_TEST_IMAGE", raising=False)
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: pytest.fail("Docker used while unset"))
        rc, out = failure_loop.run_command(tmp_path, f"{sys.executable} -c 'print(7)'")
        assert rc == 0 and "7" in out

    def test_image_runs_isolated_and_reconstructs_failed_lines(self, monkeypatch, tmp_path):
        cases = ('<testcase classname="tests.test_x.TestA" name="test_a"><failure message="assert 1 == 2"/></testcase>'
                 '<testcase classname="tests.test_x" name="test_b"/>')
        seen = {}

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.update(command=list(command), image=image, tree=tree)
            evidence.write_text(_junit_xml(tests=2, failures=1, cases=cases))
            return subprocess.CompletedProcess(command, 1, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image=IMAGE)
        assert rc == 1
        assert "FAILED tests/test_x.py::TestA::test_a - assert 1 == 2" in out
        assert seen["image"] == IMAGE and seen["command"].count("{junit}") == 1
        # the regression-registry node-id extraction works on the synthesized output
        assert failure_loop._FAILED_RE.search(out).group(1) == "tests/test_x.py::TestA::test_a"

    def test_env_var_enables_isolation(self, monkeypatch, tmp_path):
        monkeypatch.setenv("FL4WRITE_TEST_IMAGE", IMAGE)
        seen = []

        def fake_isolated(command, tree, evidence, timeout, image, **kw):
            seen.append(image)
            evidence.write_text(_junit_xml())
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(exhaustive_sandbox, "run_isolated", fake_isolated)
        rc, _ = failure_loop.run_command(tmp_path, self.CMD)
        assert rc == 0 and seen == [IMAGE]

    def test_unavailable_fails_closed_rc_125(self, monkeypatch, tmp_path):
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda *a, **k: (_ for _ in ()).throw(
                                exhaustive_sandbox.SandboxUnavailable("no docker")))
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image=IMAGE)
        assert rc == 125 and "isolation unavailable" in out

    def test_invalid_image_fails_closed_via_real_validation(self, monkeypatch, tmp_path):
        monkeypatch.setattr(exhaustive_sandbox, "_docker",
                            lambda *a, **k: pytest.fail("docker reached"))
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image="latest")
        assert rc == 125

    def test_non_pytest_command_cannot_be_isolated(self, monkeypatch, tmp_path):
        monkeypatch.setattr(executor, "_run", lambda *a, **k: pytest.fail("host run"))
        rc, out = failure_loop.run_command(tmp_path, "make test", test_image=IMAGE)
        assert rc == 125 and "not a pytest" in out

    def test_missing_report_is_reported_not_crashed(self, monkeypatch, tmp_path):
        monkeypatch.setattr(exhaustive_sandbox, "run_isolated",
                            lambda command, tree, evidence, timeout, image, **k:
                            subprocess.CompletedProcess(command, 2, "", ""))
        rc, out = failure_loop.run_command(tmp_path, self.CMD, test_image=IMAGE)
        assert rc == 2 and "no readable junit report" in out


# ───────────────── 5. exhaustive_fix case-insensitive identity ────────────

class TestCaseInsensitiveIdentity:
    def test_same_name(self):
        assert ef._same_name("KyaniteLabs/Widget", "kyanitelabs/widget")
        assert ef._same_name("FL4WRITE[BOT]", "fl4write[bot]")
        assert not ef._same_name("a/b", "a/c")
        assert not ef._same_name(None, "a/b")
        assert not ef._same_name("a/b", None)
        assert not ef._same_name(1, 1)

    def test_no_raw_inequality_left_on_identity_fields(self):
        src = (REPO_ROOT / "fl4write/exhaustive_fix.py").read_text()
        for needle in ('full_name != config.repo', 'author != config.bot_login',
                       'pr_author != author', 'head_repo != config.repo'):
            assert needle not in src, needle

    def test_full_flow_merges_with_case_variant_repo_and_login(self, tmp_path, monkeypatch):
        from test_exhaustive_fix import _FakeForge, _flow, tel  # noqa: F401

        class Variant(_FakeForge):
            identity = "FL4WRITE[BOT]"

            def repo(self, repo):
                return {"full_name": repo.upper(), "default_branch": "main", "fork": False}

            def find_pr(self, repo, branch):
                row = super().find_pr(repo, branch)
                if row:
                    row["head"]["repo"]["full_name"] = repo.upper()
                    row["base"]["repo"]["full_name"] = repo.swapcase()
                return row

        monkeypatch.setattr(ef.writeguard.telemetry, "emit", lambda *a, **k: None)
        result, forge = _flow(tmp_path, monkeypatch, forge=Variant)
        assert result["status"] == "merged", result["reason"]
        assert forge.merged_calls == 1

    def test_genuinely_different_login_is_still_blocked(self, tmp_path, monkeypatch):
        from test_exhaustive_fix import _FakeForge, _flow

        class Other(_FakeForge):
            identity = "someone-else"

        monkeypatch.setattr(ef.writeguard.telemetry, "emit", lambda *a, **k: None)
        result, forge = _flow(tmp_path, monkeypatch, forge=Other)
        assert result["status"] == "blocked" and forge.merged_calls == 0

    def test_genuinely_different_repo_is_still_blocked(self, tmp_path, monkeypatch):
        from test_exhaustive_fix import _FakeForge, _flow

        class Other(_FakeForge):
            def repo(self, repo):
                return {"full_name": "acme/other", "default_branch": "main", "fork": False}

        monkeypatch.setattr(ef.writeguard.telemetry, "emit", lambda *a, **k: None)
        result, _ = _flow(tmp_path, monkeypatch, forge=Other)
        assert result["status"] == "blocked"
