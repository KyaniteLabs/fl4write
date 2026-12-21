"""Cron-safe credential delivery (t_0a2166a1): the runner reads its
credentials directly from the 0600 env file because cron never sources
~/.bashrc (and since the 2026-11-15 refactor .bashrc only sources that
file anyway). These tests extract the REAL block from run-cycle.sh and
execute it under `env -i` — the cron condition itself, no .bashrc, no
inherited environment."""
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_SOURCE = (REPO / "run-cycle.sh").read_text()
BLOCK = _SOURCE.split(
    "# --- credential delivery, cron-safe (t_0a2166a1, 2026-11-20) -------------",
    1)[1].split(
    "# --- end credential delivery --------------------------------------------",
    1)[0].split("\n", 1)[1]


def _run_block(tmp_path, lines, *, mode=0o600, preset=None, create=True, path_prepend=None):
    home = tmp_path / "home"
    cfg_dir = home / ".config" / "fl4write"
    cfg_dir.mkdir(parents=True)
    if create:
        envf = cfg_dir / "env"
        envf.write_text("".join(lines))
        envf.chmod(mode)
    log = tmp_path / "runner.log"
    script = ["set -uo pipefail", f"LOG={log}", f"HOME={home}"]
    for k, v in (preset or {}).items():
        script.append(f"export {k}='{v}'")
    script.append(BLOCK)
    script.append('printf "TOK=%s\\n" "${CODESITTER_FORGEJO_TOKEN:-}"')
    script.append('printf "KEY=%s\\n" "${CODESITTER_DEEPSEEK_KEY:-}"')
    path = os.environ.get("PATH", "/usr/bin:/bin")
    if path_prepend is not None:
        # the fake `stat` must shadow the host's: this directory goes first
        path = f"{path_prepend}{os.pathsep}{path}"
    proc = subprocess.run(
        ["env", "-i", "PATH=" + path,
         "bash", "-c", "\n".join(script)],
        capture_output=True, text=True, timeout=20)
    assert proc.returncode == 0, proc.stderr
    out = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines())
    return out, (log.read_text() if log.exists() else "")


class TestEnvFileDelivery:
    def test_bare_assignment_loads_under_empty_env(self, tmp_path):
        out, log = _run_block(
            tmp_path, ["CODESITTER_FORGEJO_TOKEN=tok-bare-123\n",
                       'CODESITTER_DEEPSEEK_KEY="sk-quoted-456"\n'])
        assert out["TOK"] == "tok-bare-123"
        assert out["KEY"] == "sk-quoted-456"  # one wrapping quote stripped
        assert "env-file: CODESITTER_FORGEJO_TOKEN loaded" in log
        # the VALUE never reaches the log — only the name
        assert "tok-bare-123" not in log and "sk-quoted-456" not in log

    def test_export_prefixed_line_also_loads(self, tmp_path):
        out, _ = _run_block(tmp_path, ["export CODESITTER_FORGEJO_TOKEN=tok-exp\n"])
        assert out["TOK"] == "tok-exp"

    def test_permissive_mode_refused_fail_closed(self, tmp_path):
        out, log = _run_block(
            tmp_path, ["CODESITTER_FORGEJO_TOKEN=tok-leak\n"], mode=0o644)
        assert out["TOK"] == ""
        assert "not owner-private" in log and "NOT read" in log
        assert "tok-leak" not in log

    def test_preset_environment_wins_over_file(self, tmp_path):
        out, log = _run_block(
            tmp_path, ["CODESITTER_FORGEJO_TOKEN=tok-file\n"],
            preset={"CODESITTER_FORGEJO_TOKEN": "tok-preset"})
        assert out["TOK"] == "tok-preset"
        assert "env-file: CODESITTER_FORGEJO_TOKEN loaded" not in log

    def test_missing_file_warns_when_no_credentials(self, tmp_path):
        out, log = _run_block(tmp_path, [], create=False)
        assert out["TOK"] == "" and out["KEY"] == ""
        assert "missing and no credentials" in log


class TestInteractiveContractUntouched:
    def test_bashrc_fallback_still_present(self):
        # the interactive-shell path (.bashrc literal exports) must keep
        # working — the env file is an ADDITIONAL source, not a replacement
        assert "_bashrc_export CODESITTER_FORGEJO_TOKEN" in _SOURCE
        assert "_bashrc_export CODESITTER_DEEPSEEK_KEY" in _SOURCE

    def test_block_references_no_secret_literals(self):
        # no value can be baked into the runner script itself
        for needle in ("CODESITTER_FORGEJO_TOKEN=", "CODESITTER_DEEPSEEK_KEY="):
            hits = [ln for ln in BLOCK.splitlines()
                    if needle in ln and not ln.lstrip().startswith("#")]
            assert all("${" in ln or "grep" in ln or "$1" in ln for ln in hits), hits


def _fake_stat(tmp_path, bsd_mode):
    """A `stat` that behaves like BSD/macOS stat: GNU `-c` is an illegal
    option (exit 1), `-f %Lp` prints the given mode. ``bsd_mode=None`` makes
    BOTH forms fail (a stat we cannot read a mode from at all). The shim
    shadows the host stat through PATH, so the block's fallback is exercised
    on Linux CI exactly as a macOS runner would hit it."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "stat"
    shim.write_text(
        "#!/bin/sh\n"
        '# fake BSD/macOS stat (GH #54 regression)\n'
        'if [ "$1" = "-c" ]; then\n'
        '    echo "stat: illegal option -- c" >&2\n'
        '    exit 1\n'
        'fi\n'
        'if [ "$1" = "-f" ] && [ "$2" = "%Lp" ] && [ -n "' + (bsd_mode or "") + '" ]; then\n'
        '    echo "' + (bsd_mode or "") + '"\n'
        '    exit 0\n'
        'fi\n'
        'echo "stat: usage: stat [-FlLnqrsx] [-f format] file ..." >&2\n'
        "exit 1\n")
    shim.chmod(0o755)
    return bin_dir


class TestBsdStatFallback:
    """GH #54: `stat -c %a` is GNU-only. On macOS/BSD it fails, the mode read
    '?' and every 0600 env file was refused as not owner-private — the
    credentials silently never loaded. The block must fall back to the BSD
    form and keep refusing anything it cannot read as owner-private."""

    def test_bsd_stat_fallback_loads_private_file(self, tmp_path):
        fake_bin = _fake_stat(tmp_path, "600")
        out, log = _run_block(
            tmp_path, ["CODESITTER_FORGEJO_TOKEN=tok-bsd-123\n"],
            path_prepend=fake_bin)
        assert out["TOK"] == "tok-bsd-123"
        assert "env-file: CODESITTER_FORGEJO_TOKEN loaded" in log
        assert "not owner-private" not in log

    def test_bsd_stat_fallback_still_refuses_permissive_file(self, tmp_path):
        fake_bin = _fake_stat(tmp_path, "644")
        out, log = _run_block(
            tmp_path, ["CODESITTER_FORGEJO_TOKEN=tok-leak\n"],
            path_prepend=fake_bin)
        assert out["TOK"] == ""
        assert "mode 644 is not owner-private" in log and "NOT read" in log
        assert "tok-leak" not in log

    def test_unreadable_mode_is_refused_fail_closed(self, tmp_path):
        # neither stat form answers: the mode is unknown, so the file is NOT
        # read (an unknown mode is never treated as owner-private)
        fake_bin = _fake_stat(tmp_path, None)
        out, log = _run_block(
            tmp_path, ["CODESITTER_FORGEJO_TOKEN=tok-unknown\n"],
            path_prepend=fake_bin)
        assert out["TOK"] == ""
        assert "mode ? is not owner-private" in log
        assert "tok-unknown" not in log

    def test_block_names_both_stat_forms(self):
        # tripwire: the fallback is the BSD form, tried after the GNU one
        assert "stat -c %a" in BLOCK and "stat -f %Lp" in BLOCK
        assert BLOCK.index("stat -c %a") < BLOCK.index("stat -f %Lp")
