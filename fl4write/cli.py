"""Cron adapter — the v1 trigger. One cycle for one configured repo.

Usage: python3 -m fl4write.cli <config.yaml> [--live] [--fixes] [--issues] [--omni]

Diff fetching (the required get_diff): gh pr diff for GitHub-primary repos,
git diff for Forgejo-primary when gh can't reach it. Keys are read at runtime
from the environment, falling back to the org config store for model routes
(never inlined). Shadow is a per-repo CONFIG field (shadow: true = log
findings, post nothing); a config that omits it runs LIVE, and --live forces
live mode regardless (F11-E003 doc-truth: the old doc claimed a log-only
default that the schema never had — bare execution was always live).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from .writeguard import OutOfBoundsWrite
from . import scrub, writeguard
from .config import assert_credential_endpoints_trusted, load_config
from .engine import run_cycle
from .models import PullRequest
from .telemetry import TelemetryCustodyError

log = logging.getLogger("fl4write.cli")


def _gh(*args: str) -> str:
    try:
        out = subprocess.run(  # fixed argv, gh-managed auth

            ["gh", *args], capture_output=True, text=True, timeout=120
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"gh {' '.join(args[:2])} timed out after 120s") from exc
    except OSError as exc:
        # F9-D005: a missing gh binary or other process error is a DIFF
        # unavailable, not a raw traceback through the cycle
        raise RuntimeError(f"gh {' '.join(args[:2])} unavailable: {exc}") from exc
    if out.returncode != 0:
        raise RuntimeError(
            f"gh {' '.join(args[:2])} failed: {scrub.redact_credentials(out.stderr[-200:])}"
        )
    return out.stdout


def _find_provider_api_key(node: object, provider_name: str) -> str | None:
    if isinstance(node, dict):
        if node.get("provider") == provider_name or node.get("name") == provider_name:
            key = node.get("apiKey")
            if isinstance(key, str) and key:
                return key
        for k, v in node.items():
            if k == provider_name and isinstance(v, dict):
                key = v.get("apiKey")
                if isinstance(key, str) and key:
                    return key
            found = _find_provider_api_key(v, provider_name)
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _find_provider_api_key(item, provider_name)
            if found:
                return found
    return None


def _org_model_keys() -> None:
    """Populate model key envs from the org config store if unset (runtime
    key reading — keys are never inlined into prompts or configs)."""
    raw_path = os.environ.get("FL4WRITE_SINTER_CONFIG")
    store = Path(raw_path) if raw_path else Path.home() / ".config/fl4write/models.json"
    try:
        cfg = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        log.debug("org model store %s unavailable: %s", store, type(exc).__name__)
        return
    if not isinstance(cfg, dict):
        return
    if not os.environ.get("CODESITTER_QWEN_KEY"):
        try:
            qkey = cfg["fallbacks"]["harness"][0]["apiKey"]
            if isinstance(qkey, str) and qkey:
                os.environ["CODESITTER_QWEN_KEY"] = qkey
        except (KeyError, IndexError, TypeError):
            pass
    if not os.environ.get("CODESITTER_DEEPSEEK_KEY"):
        dkey = _find_provider_api_key(cfg, "deepinfra")
        if dkey:
            os.environ["CODESITTER_DEEPSEEK_KEY"] = dkey


def make_get_diff(repo: str) -> Callable[[PullRequest], tuple[set[str], str] | None]:
    def get_diff(pr: PullRequest) -> tuple[set[str], str] | None:
        """None = the diff could NOT be fetched. The engine then skips the PR
        WITHOUT marking it reviewed — an empty set here used to ground NOTHING,
        post "🎉 clean" over real findings, and record the SHA as reviewed
        forever (LEARNINGS #3, reborn on the error path — audit C1)."""
        try:
            text = _gh("pr", "diff", str(pr.number), "--repo", repo)
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise  # the law: these propagate as themselves, never converted to "diff unavailable"
        except RuntimeError as exc:
            # F14-D015: only the ACTUAL oversized response is labeled
            # oversized — every other gh failure (missing binary, timeout,
            # auth, transport) was mislabeled and hid the real cause
            _msg = str(exc)
            if "406" in _msg or "Not Acceptable" in _msg or ">20k" in _msg:
                log.warning("diff unavailable for %s#%s: oversized (>20k lines) — deferred",
                            repo, pr.number)
            else:
                log.warning("diff unavailable for %s#%s: %s", repo, pr.number,
                            _msg[:160])
            return None
        # Shared complete-block destination parsing handles rename ambiguity
        # and Git's quoted paths consistently with analyzer grounding.
        from .analyzer import _diff_path_texts
        files = set(_diff_path_texts(text))
        if not files:
            files = set(re.findall(r"^\+\+\+ b/(.+)$", text, re.MULTILINE))
        return files, text

    return get_diff


def _install_sigterm_handler() -> None:
    import signal

    def _handler(signum: int, frame: object) -> None:
        raise SystemExit(128 + signum)

    try:
        signal.signal(signal.SIGTERM, _handler)
    except (ValueError, OSError):
        pass


def _probe_adoption(config, forge_adapter=None) -> None:
    """Surveillance: verify the IN-REPO config still exists on the default
    branch; alert on loss. GitHub-primary uses the gh CLI; any other primary
    probes BOTH config names via the forge adapter (the gh path 404s there).
    Extracted for testability (the Critic's blocking item: the probe must be
    exercisable by tests, not re-implemented by them)."""
    import logging

    if forge_adapter is None:
        present = False
        inconclusive = False
        for name in (".fl4write.yaml", ".codesitter.yaml"):
            try:
                probe = subprocess.run(
                    ["gh", "api", f"repos/{config.repo}/contents/{name}", "--jq", ".name"],
                    capture_output=True, text=True, timeout=30,
                )
            except (subprocess.TimeoutExpired, OSError):
                # a failed probe is NOT an adoption loss (audit A9: rate-limit
                # 401/403 used to fire false re-adopt alerts)
                inconclusive = True
                break
            if probe.returncode == 0:
                present = True
                break
            if "404" not in (probe.stderr or ""):
                inconclusive = True
                break
        if inconclusive:
            print(f"ALERT: config probe inconclusive for {config.repo} (probe failed — not an adoption-loss claim)")
            return
    else:
        results = [
            forge_adapter.path_exists(config.repo, ".fl4write.yaml"),
            forge_adapter.path_exists(config.repo, ".codesitter.yaml"),
        ]
        if any(r is True for r in results):
            present = True
        elif any(r is None for r in results):
            # unqueryable is NOT absent (Sol audit + Critic residual): a
            # forge outage must not fire false re-adopt alerts
            print(f"ALERT: config probe inconclusive for {config.repo} (forge unqueryable — not an adoption-loss claim)")
            return
        else:
            present = False
    if not present:
        print(f"ALERT: adoption lost — no .fl4write.yaml or .codesitter.yaml on {config.repo} default branch (re-adopt)")
        logging.getLogger("fl4write.cli").warning("adoption probe negative for %s", config.repo)


_KNOWN_FLAGS = ("--live", "--fixes", "--issues", "--omni", "--static-only")
_HELP_FLAGS = ("-h", "--help")
_USAGE = (
    "usage: python3 -m fl4write.cli <config.yaml> [--live] [--fixes] [--issues] [--omni] [--static-only] [--pr <N>]\n\n"
    "Flags:\n"
    "  --live         Force live posting (default follows config 'shadow', which defaults to false = LIVE)\n"
    "  --fixes        Enable autonomous fix-lane PRs when allowed by config\n"
    "  --issues       Enable issue triage lane when issues_enabled is true\n"
    "  --omni         Enable full-tree omnisweep mode with raised per-cycle file cap\n"
    "  --static-only  Run deterministic verify + MP1-MP9 static checks only (zero LLM calls)\n"
    "  --pr <N>       Review only open PR #N (skips post-merge, retro, omni, ci_watch, issues, pruning)\n"
    "  -h, --help     Show this help message and exit 0\n"
)
# MECE round-3 (terra F3-004): a whitelisted --shadow flag was a fake-safety
# trap (--live --shadow ran LIVE). Only flags the CLI actually acts on are
# known. MECE round-6 (luna-max F6-301): shadow is CONFIGURED per repo
# (schema default false; the fleet sets it explicitly) — --live is the
# explicit live belt, never implied by the absence of a flag.


def _is_flag_token(arg: str) -> bool:
    """Single- AND double-dash tokens are flags; bare "-" alone stays a
    positional (stdin convention). Round-4 hunt: single-dash typos like
    -live slipped the typo guard and became a phantom config path."""
    return arg.startswith("-") and len(arg) > 1


def _unknown_flags(argv: list[str]) -> list[str]:
    """Flags the CLI does not know. MECE round-1 (sol F1-006): unknown
    arguments were silently ignored — a typo like --lvie for --live ran the
    cycle in the WRONG mode (silent mis-operation, and worse for shadow-mode
    typos). Every flag must be explicit."""
    out: list[str] = []
    args = argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--pr":
            i += 2
            continue
        if a.startswith("--pr="):
            i += 1
            continue
        if _is_flag_token(a) and a not in _KNOWN_FLAGS:
            out.append(a)
        i += 1
    return out


def _cycle_budget_s() -> int | None:
    """Parse FL4WRITE_CYCLE_BUDGET_S (default 840). None = invalid: the
    error is printed and the caller must exit 2 — a raw ValueError traceback
    or a silently already-expired (negative) deadline is a misconfiguration
    (MECE round-5, luna F5-004)."""
    raw = os.environ.get("FL4WRITE_CYCLE_BUDGET_S", "840")
    try:
        budget_s = int(raw)
    except ValueError:
        print(f"FL4WRITE_CYCLE_BUDGET_S must be an integer, got {raw!r}", file=sys.stderr)
        return None
    if budget_s <= 0:
        print(f"FL4WRITE_CYCLE_BUDGET_S must be positive, got {budget_s}", file=sys.stderr)
        return None
    if budget_s > 86400:
        print(f"FL4WRITE_CYCLE_BUDGET_S too large (max 86400), got {budget_s}",
              file=sys.stderr)
        return None  # F14-D016: an unbounded budget overflowed the deadline
    return budget_s


def _extract_only_pr(argv: list[str]) -> tuple[int | None, list[str]] | None:
    """Extract optional --pr <N> / --pr=<N> (positive int). Returns None on invalid value."""
    rest: list[str] = []
    only_pr: int | None = None
    args = argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--pr" or a.startswith("--pr="):
            raw = args[i + 1] if a == "--pr" and i + 1 < len(args) else a.partition("=")[2]
            if not raw.isdecimal() or int(raw) <= 0:
                print(f"--pr requires a positive integer PR number, got {raw!r}", file=sys.stderr)
                return None
            if only_pr is not None:
                print("--pr may only be specified once", file=sys.stderr)
                return None
            only_pr = int(raw)
            i += 2 if a == "--pr" else 1
            continue
        rest.append(a)
        i += 1
    return only_pr, rest


def _parse_argv(argv: list[str]) -> tuple[str, bool, bool, bool, bool, int | None] | None:
    """Typo guard + positional contract. None = refuse (message printed,
    caller exits 2). Returns (config_path, live, run_fixes, run_issues, omni, only_pr)."""
    unknown = _unknown_flags(argv)
    if unknown:
        print(f"unknown flag(s): {', '.join(unknown)} — refusing to run (typo guard)",
              file=sys.stderr)
        return None
    pr_parsed = _extract_only_pr(argv)
    if pr_parsed is None:
        return None
    only_pr, rest = pr_parsed
    if not rest:
        print("usage: python3 -m fl4write.cli <config.yaml> [--live] [--fixes] [--issues] [--omni] [--static-only] [--pr <N>]", file=sys.stderr)
        return None
    positionals = [a for a in rest if not _is_flag_token(a)]
    if len(positionals) != 1:
        print(f"expected exactly ONE config path, got {len(positionals)} "
              f"positional argument(s) — refusing to run (typo guard)",
              file=sys.stderr)
        return None
    return (positionals[0], "--live" in rest, "--fixes" in rest,
            "--issues" in rest, "--omni" in rest, only_pr)


def _config_error_detail(exc: Exception) -> list[str]:
    """F13-D005: validation errors embed INPUT VALUES — a secret-bearing
    extra field used to print its value verbatim. Surface only field
    locations and error types; full detail goes to the log."""
    _detail = []
    _errs = getattr(exc, "errors", None)
    if callable(_errs):
        try:
            for _e in _errs():
                _loc = ".".join(str(x) for x in _e.get("loc", ()))
                _detail.append(f"{_loc or '?'}:{_e.get('type', 'invalid')}")
        except (AttributeError, TypeError, KeyError, ValueError):
            _detail = []
    if not _detail:
        _detail = [type(exc).__name__]
    return _detail


def _load_config_or_report(config_path: str) -> Any | None:
    """None = config error already reported (caller exits 2)."""
    try:
        # F8-005: a missing/unreadable/malformed config is a concise CLI
        # error with exit 2 — never an uncaught traceback
        config = load_config(config_path)
        assert_credential_endpoints_trusted(config, source=str(config_path))
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — fail loudly but readably
        _detail = _config_error_detail(exc)
        # F14-D002: NEVER log the raw exception — pydantic embeds the
        # input_value (a secret-bearing field printed its value verbatim)
        log.error("config load failed for %s: fields=%s", config_path,
                  "; ".join(_detail)[:200])
        print(f"config error: {'; '.join(_detail)[:200]} — see log for detail",
              file=sys.stderr)
        return None
    return config


def _apply_flag_overrides(config: Any, *, live: bool, omni: bool, static_only: bool = False) -> Any:
    if omni:
        # One-shot prelaunch kick: a NORMAL run_cycle (CycleLock, deadline,
        # one-state-owner all preserved) with the per-cycle file cap raised —
        # repeated capped cycles under the same lock, never a side door.
        # (audit A10: this used to reload the config right after, discarding
        # the override — the flag was dead.)
        config = config.model_copy(update={
            "omnisweep": config.omnisweep.model_copy(update={"enabled": True, "max_files_per_cycle": 50}),
        })
    if static_only:
        config = config.model_copy(update={"static_only": True, "static_checks": True})
    if live:
        config = config.model_copy(update={"shadow": False})
    return config


def _native_diff_getter(
    config: Any, primary_binding: Any,
) -> tuple[Callable[[PullRequest], tuple[set[str], str] | None], Any]:
    """Forgejo-primary uses the adapter's native .diff endpoint (the gh path
    404s there — every PR would defer forever, the dead-adapter failure)."""
    from .forges import adapter_for as _af

    native = _af(primary_binding)

    def diff_getter(pr: PullRequest) -> tuple[set[str], str] | None:  # noqa: E731 - closure over adapter
        return native.get_pr_diff(config.repo, pr.number)
    return diff_getter, native


def _bind_github_app_auth(config: Any, primary_binding: Any) -> Any | None:
    """GitHub App auth: every github.com interaction signed as fl4write[bot].
    Installation resolved PER REPO — the app has separate org and user
    installations and a token from the wrong one 404s. Returns the (possibly
    re-identified) config, or None = refuse this repo (caller exits 2)."""
    from .forge_urls import is_github_base as _gh_host

    try:
        from .appauth import install_token_to_env

        install_token_to_env(repo=config.repo)
        # MECE round-3 (terra F3-003): adapters read the token under the
        # BINDING's token_env name (e.g. CODESITTER_GITHUB_TOKEN in fleet
        # configs, GHT in tests) — mirror the minted token there or the
        # adapter runs unauthenticated.
        # MECE round-7 (sol F7-D008): mirror ONLY into GitHub-host
        # bindings — a Forgejo mirror must never receive the GitHub App
        # token (its own credential is its own token_env)
        # F14-D003 (reopened F3-D003): bind the minted token
        # UNCONDITIONALLY — the old 'only if unset' kept a personal PAT in
        # the adapter while comments were searched as fl4write[bot],
        # producing unrecognized persistent comments and repeated posts
        for binding in config.forges.values():
            if binding.token_env and _gh_host(binding.api_base):
                os.environ[binding.token_env] = os.environ.get("CODESITTER_GITHUB_TOKEN", "")
        return config.model_copy(update={"bot_login": "fl4write[bot]"})
    except TelemetryCustodyError:
        raise
    except OutOfBoundsWrite:
        raise
    except Exception as exc:  # noqa: BLE001 — App auth failure degrades to guard-checked PAT fallback
        # PAT fallback is a WRITE path: it must never hand a personal
        # account's full-scope token to a repo outside KyaniteLabs. Fail
        # closed there (card t_c7791d3f) instead of running the cycle as
        # simongonzalezdc when the App installation is missing/revoked.
        if not writeguard.write_allowed(primary_binding.api_base, config.repo):
            if not isinstance(exc, writeguard.OutOfBoundsWrite):
                # OutOfBoundsWrite already emitted its own refusal in
                # appauth; any other App failure gets one here.
                err = writeguard.refuse(
                    "pat_fallback_not_allowlisted",
                    writeguard.host_of(primary_binding.api_base),
                    config.repo, "POST", "cli.main")
                detail: object = err
            else:
                detail = exc
            print(f"ERROR: GitHub App auth failed ({scrub.redact_credentials(str(detail))}); {config.repo} is "
                  f"outside the write allowlist — refusing the PAT fallback "
                  f"and skipping this repo", file=sys.stderr)
            return None
        print(f"WARNING: GitHub App auth failed ({scrub.redact_credentials(str(exc))}); falling back to PAT", file=sys.stderr)
        # The configured identity belongs to the selected PAT account.
        # Keep it so existing comments remain recognizable on fallback.
        return config


def _print_cycle_summary(report: Any, config: Any) -> None:
    from . import telemetry as _tel
    _cal = _tel.calibration_snapshot()
    if _cal:
        print(f"calibration: {_cal}")
    for model, st in _tel.route_stats().items():
        print(f"route {model}: {st['ok']}/{st['calls']} ok, parse_fail={st['parse_fail']}, "
              f"lat={st['latency_s']:.0f}s, tok_in={st['prompt_tokens']}, tok_out={st['completion_tokens']}")
    for a in report.alerts:
        print(f"ALERT: {a}")
    print(format_cycle_line(report, config))


def main() -> int:
    _install_sigterm_handler()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if any(a in _HELP_FLAGS for a in sys.argv[1:]):
        print(_USAGE, end="")
        return 0
    parsed = _parse_argv(sys.argv)
    if parsed is None:
        return 2
    config_path, live, run_fixes, run_issues, omni, only_pr = parsed
    config = _load_config_or_report(config_path)
    if config is None:
        return 2
    config = _apply_flag_overrides(config, live=live, omni=omni, static_only="--static-only" in sys.argv[1:])
    if only_pr is not None:
        config = config.model_copy(update={
            "post_merge": config.post_merge.model_copy(update={"enabled": False}),
            "retro_audit": config.retro_audit.model_copy(update={"enabled": False}),
            "omnisweep": config.omnisweep.model_copy(update={"enabled": False}),
            "ci_watch": config.ci_watch.model_copy(update={"enabled": False}),
            "issues_enabled": False,
        })
        run_issues = False
    # Diff getter is FORGE-AWARE: GitHub-primary keeps the gh-CLI path;
    # Forgejo-primary uses the adapter's native .diff endpoint.
    primary_binding = next((b for b in config.forges.values() if b.role == "primary"), None)
    if primary_binding is None:
        print("config error: exactly one primary forge binding is required", file=sys.stderr)
        return 2
    from .forge_urls import is_github_base as _gh_host

    native = None
    if _gh_host(primary_binding.api_base):
        diff_getter = make_get_diff(config.repo)
    else:
        diff_getter, native = _native_diff_getter(config, primary_binding)
    # MECE round-2 (glm F2-105): Forgejo-primary repos skipped entirely —
    # minting for a repo with no GH installation failed + fell back to PAT
    # EVERY cycle (noise + wrong login on the FJ surface).
    if _gh_host(primary_binding.api_base):
        config = _bind_github_app_auth(config, primary_binding)
        if config is None:
            return 2
    _org_model_keys()
    state_path = Path.home() / ".fl4write" / f"{config.repo.replace('/', '__')}.state.json"
    budget_s = _cycle_budget_s()
    if budget_s is None:
        return 2  # error already printed by the helper
    try:
        report = run_cycle(
            config,
            state_path,
            get_diff=diff_getter,
            run_fixes=run_fixes,
            run_issues=run_issues,
            deadline=time.monotonic() + budget_s,
            only_pr=only_pr,
        )
    except (KeyboardInterrupt, SystemExit):
        raise
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — App auth failure degrades to guard-checked PAT fallback  # noqa: BLE001 — top-level CLI exit-1 boundary
        log.error("cycle crashed for %s: %s: %s", config.repo, type(exc).__name__,
                  scrub.inline(str(exc), 200))
        print(f"ERROR: cycle crashed for {config.repo}: {type(exc).__name__}", file=sys.stderr)
        return 1
    # Config-presence surveillance (learning 16) — FORGE-AWARE (2026-09-01):
    # the old gh-only probe 404'd every cycle on Forgejo-primary repos and
    # fired false "adoption lost" alerts, live-observed on the 23:00 cycle.
    _probe_adoption(config, native if not _gh_host(primary_binding.api_base) else None)
    _print_cycle_summary(report, config)
    return cycle_exit_code(report)


def cycle_exit_code(report) -> int:
    """A cycle whose LISTINGS failed is an ERROR cycle (t_0a2166a1): the
    runner's aggregate counts this exit, and the old always-0 return
    printed "N ok / 0 errors" next to a wall of HTTP 403 listing failures
    (live 2026-11-20 17:00/18:00: 56 x 403, "16 ok / 0 errors"). Model
    parks and contained per-PR forge errors stay non-fatal — they are
    counted in the cycle line — but a listing failure means the cycle did
    NOT see the repo it was asked to review."""
    return 1 if report.listing_failures else 0


def format_cycle_line(report, config) -> str:
    """The per-repo cycle line, extracted for BEHAVIORAL testing (the Critic's
    residual: source-inspection is a tripwire, not a test). Pure: no prints."""
    return (
        f"fl4write cycle: repo={report.repo} scanned={report.scanned} "
        f"reviewed={report.reviewed} shadow={config.shadow} "
        f"postmerge={report.postmerge_reviewed} "
        f"retro={report.retro_reviewed} retro_zombie={report.retro_zombies} "
        f"omni={report.omni_scanned}/{report.omni_findings}f "
        f"ci_red={report.ci_red_heads} ci_fix={report.ci_fix_prs_opened} "
        f"ci_esc={report.ci_escalations} "
        f"already_done={report.already_done} mirror_dedup={report.mirror_dedup} dep_skipped={report.skipped_dependency} model_down={report.model_unavailable} model_truncated={report.model_truncated} "
        f"model_parked={report.model_parked} "
        f"mirror_degraded={report.mirror_degraded} listing_failures={report.listing_failures} "
        f"gate_dropped={report.gatekeeper_dropped} gate_fail={report.gatekeeper_failed} "
        f"verify_unv={report.verify_unverified_infra}i/{report.verify_unverified_policy}p "
        f"fix_attempts={report.fix_attempts} fix_fail={report.fix_failures} fix_prs={report.fix_prs_opened} "
        f"fix_merged={report.fix_prs_merged} issues_triaged={report.issues_triaged} "
        f"acceptance={report.acceptance.get('rate', 'n/a')} "
        f"findings={report.findings_total + report.omni_findings}"
    )


if __name__ == "__main__":
    raise SystemExit(main())
