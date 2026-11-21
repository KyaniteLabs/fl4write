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


def _run_block(tmp_path, lines, *, mode=0o600, preset=None, create=True):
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
    proc = subprocess.run(
        ["env", "-i", "PATH=" + os.environ.get("PATH", "/usr/bin:/bin"),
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
