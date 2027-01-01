"""Explicit local desk decisions, bound to immutable recon evidence."""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import urllib.parse
from pathlib import Path

from .exhaustive_evidence import EvidenceError, verify_bundle
from .state import _atomic_write


class AdjudicationError(RuntimeError):
    pass


def fingerprint(finding: dict) -> str:
    return hashlib.sha256(json.dumps(finding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise AdjudicationError("duplicate desk JSON key")
    return value


# Standing carve-out (Lever 3, 2026-09-27): recon re-flagged the fleet's
# ~100 *.fl4write.yaml model endpoints ("Configuration exposes a private IP
# address...", "Insecure HTTP endpoint...") every round, and the desk
# re-invalidated them every round. Policy, settled once: plain-http to a
# non-routable private/loopback host IS the documented accepted posture for
# LAN self-hosting (config.ModelRoute: "http allowed: BYO-LLM localhost
# routers"), so those rows are adjudicated invalid here instead of returning
# as desk work. Narrow by construction — only an `endpoint:` config line
# whose URL host is loopback or RFC1918/ULA/link-local, with no userinfo and
# no credential query parameter, and whose message does not assert a
# credential leak. Public/routable endpoints and credentials still flag.
_ENDPOINT_LINE = re.compile(r"^\s*endpoint\s*:\s*[\"']?(https?://[^\s\"']+)", re.IGNORECASE)
# Credential-bearing query keys match by marker SUBSTRING against the
# punctuation-stripped key name, not by exact name: the desk invariant is
# that credential parameters still reach the desk, so an unrecognized
# credential spelling ("authorization", "pass", "userkey", "client_secret",
# "api-key", ...) must fail OUT of the carve-out (still flag). Exact-name
# set membership leaked exactly that way (review 2026-09-27: authorization/
# pass/userkey/client_secret were all suppressed). A false positive here
# merely keeps a benign row on the desk — the safe direction.
_CREDENTIAL_QUERY_MARKERS = (
    "token", "key", "secret", "password", "passwd", "pass", "pwd",
    "auth", "credential", "cred", "signature", "bearer",
    "jwt", "cookie", "session", "oauth", "webhook", "signing", "pat", "ssrf", "mitm",
)
_CREDENTIAL_MESSAGE_MARKERS = (
    "credential", "secret", "token", "password", "passwd", "pwd",
    "api key", "api-key", "api_key", "apikey", "bearer", "private key", "private-key",
    "private_key", "privatekey", "userinfo",
    "jwt", "cookie", "session", "oauth", "webhook", "signing", "pat", "ssrf", "mitm",
)


def _message_asserts_leak(message: str) -> bool:
    """Cycle-3: the old substring check missed leak synonyms (passwd, pwd,
    bearer…) and would false-hit inside words. Word-boundary matching on
    an extended marker set: a leak assertion still flags, always."""
    low = message.lower()
    return any(re.search(r"\b" + re.escape(m) + r"s?\b", low)
               for m in _CREDENTIAL_MESSAGE_MARKERS)
_NON_ROUTABLE_V4 = tuple(
    ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_NON_ROUTABLE_V6 = tuple(
    ipaddress.ip_network(net) for net in ("fc00::/7", "fe80::/10")  # ULA, link-local
)


def _non_routable_private(host: str) -> bool:
    """Loopback or non-routable private literal: RFC1918, IPv6 ULA/link-local,
    loopback, `localhost`. A public DNS name or routable IP is never private."""
    from .config import _loopback_host

    if _loopback_host(host):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in net for net in (_NON_ROUTABLE_V4 if address.version == 4 else _NON_ROUTABLE_V6))


def _credential_query_key(name: str) -> bool:
    """Does a query-parameter name carry a credential marker in any spelling?"""
    normalized = re.sub(r"[^a-z0-9]", "", name.lower())
    return any(marker in normalized for marker in _CREDENTIAL_QUERY_MARKERS)


def _iter_unquote(value: str, limit: int = 16) -> str:
    cur = value
    for _ in range(limit):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_fl4write_config_path(path: object) -> bool:
    if not isinstance(path, str) or not path:
        return False
    name = path.rsplit("/", 1)[-1]
    return name == ".fl4write.yaml" or name.endswith(".fl4write.yaml")


def _accepted_endpoint_line(line: str) -> bool:
    match = _ENDPOINT_LINE.match(line)
    if match is None:
        return False
    url = match.group(1)
    if any(ord(c) < 0x20 for c in url):
        return False
    _, _, rest = url.partition("://")
    authority = re.split(r"[/?#\s]", rest, maxsplit=1)[0]
    if "@" in authority:
        return False  # credential in userinfo: still flags
    if authority.startswith("["):  # bracketed IPv6 literal
        close = authority.find("]")
        if close <= 1:
            return False
        host = authority[1:close]
        tail = authority[close + 1:]
        if tail and not tail.startswith(":"):
            return False
    else:
        host = authority.split(":", 1)[0]
    host = host.strip().lower()
    if not host or not _non_routable_private(host):
        return False
    query = url.split("?", 1)[1].split("#", 1)[0] if "?" in url else ""
    if any(_credential_query_key(_iter_unquote(part.split("=", 1)[0]))
           for part in query.split("&") if part):
        return False
    return True


def accepted_lan_endpoint(finding: dict) -> bool:
    """Does this recon finding target the accepted LAN self-hosting posture?

    True only when the finding sits in ``*.fl4write.yaml`` / ``.fl4write.yaml``,
    every non-blank, non-comment evidence line is a non-routable private or
    loopback ``endpoint:`` URL with no embedded credential (iteratively
    unquoted), and the finding's message does not assert a credential/auth leak.
    """
    if "path" in finding and not _is_fl4write_config_path(finding.get("path")):
        return False
    evidence_lines = [ln for ln in str(finding.get("evidence", "")).splitlines()
                      if ln.strip() and not ln.lstrip().startswith("#")]
    if not evidence_lines or not all(_accepted_endpoint_line(ln) for ln in evidence_lines):
        return False
    message = str(finding.get("message", "")).lower()
    return not _message_asserts_leak(message)


def apply_endpoint_carveout(findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """Split recon findings into (actionable, carved). Carved rows are the
    standing-policy invalids above; they stay recorded in the round artifact
    (log-what-you-dropped) — suppressed from repair, never silently erased."""
    actionable_rows: list[dict] = []
    carved_rows: list[dict] = []
    for row in findings:
        (carved_rows if accepted_lan_endpoint(row) else actionable_rows).append(row)
    return actionable_rows, carved_rows


def read_decision(path: Path) -> tuple[dict, bytes]:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise AdjudicationError("desk decision is not a bounded regular file")
        raw = path.read_bytes()
        if len(raw) > 1024 * 1024:
            raise AdjudicationError("desk decision exceeds size limit")
        return json.loads(raw, object_pairs_hook=_unique), raw
    except (OSError, ValueError) as exc:
        raise AdjudicationError("desk decision is unreadable or malformed") from exc


def actionable(value: dict, head: str, recon: dict, findings: list[dict]) -> list[dict]:
    """A reviewer label is provenance; choosing this input is the operator's trust decision."""
    if (not isinstance(value, dict)
            or set(value) != {"version", "reviewed_head", "recon_sha256", "reviewer", "decisions"}
            or type(value["version"]) is not int or value["version"] != 1
            or value["reviewed_head"] != head or value["recon_sha256"] != recon["sha256"]
            or not isinstance(value["reviewer"], str) or not value["reviewer"].strip()
            or not isinstance(value["decisions"], list)):
        raise AdjudicationError("desk decision identity or shape is invalid")
    verdicts = {}
    for row in value["decisions"]:
        if (not isinstance(row, dict) or set(row) != {"finding_id", "verdict", "rationale"}
                or not isinstance(row["finding_id"], str) or row["finding_id"] in verdicts
                or row["verdict"] not in ("valid", "invalid", "duplicate")
                or not isinstance(row["rationale"], str) or not row["rationale"].strip()):
            raise AdjudicationError("desk disposition is incomplete or ambiguous")
        verdicts[row["finding_id"]] = row["verdict"]
    if set(verdicts) != {fingerprint(row) for row in findings}:
        raise AdjudicationError("desk dispositions do not exactly cover recon findings")
    # A duplicate label alone never suppresses an unresolved valid defect.
    return [row for row in findings if verdicts[fingerprint(row)] != "invalid"]


def apply_decision(directory: Path, head: str, common: dict, artifacts: Path, pending: dict) -> list[dict]:
    """Request or replay source-bound desk decisions before the runner tests them."""
    recon = pending.get("recon_evidence_bundle", pending["evidence_bundle"])
    if "adjudication_sha256" in pending:
        # Accepted bytes are already sealed; external edits cannot change a retry.
        source = verify_bundle(pending["evidence_bundle"])["desk-adjudication.json"]
    else:
        source = directory / (recon["sha256"] + ".json")
        if not source.exists():
            _atomic_write(artifacts / "desk-request.json", {
                "filename": source.name,
                "findings": common["findings"],
                "template": {"version": 1, "reviewed_head": head, "recon_sha256": recon["sha256"],
                             "reviewer": "", "decisions": [
                                 {"finding_id": ident, "verdict": "REVIEW_REQUIRED", "rationale": ""}
                                 for ident in sorted({fingerprint(row) for row in common["findings"]})]},
            })
            raise AdjudicationError(f"desk decisions required for recon {recon['sha256']}; see desk-request.json")
    value, raw = read_decision(source)
    active = actionable(value, head, recon, common["findings"])
    target = artifacts / "desk-adjudication.json"
    fd, tmp_name = tempfile.mkstemp(prefix=".desk-adj-", suffix=".tmp", dir=artifacts)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, target)
    except BaseException:  # fl4write: allow-MP1: unlinks temp file (OSError suppressed) then bare re-raise preserves guard identity
        with contextlib.suppress(OSError):
            Path(tmp_name).unlink(missing_ok=True)
        raise
    common.update(recon_evidence_bundle=recon, adjudication_sha256=hashlib.sha256(raw).hexdigest(),
                  valid_finding_count=len(active))
    return active


def verified_findings(row: dict, paths: dict[str, Path] | None = None) -> list[dict]:
    """Recompute disposition counts from sealed raw evidence, never a state counter."""
    try:
        paths = paths or verify_bundle(row["evidence_bundle"])
        raw_findings = json.loads(paths["worker-result.json"].read_bytes())["findings"]
        if (not isinstance(raw_findings, list) or row.get("findings") != raw_findings
                or type(row.get("finding_count")) is not int or row["finding_count"] != len(raw_findings)
                or json.loads(paths["manifest.json"].read_bytes()).get("head") != row["reviewed_head"]
                or json.loads(paths["selected-request.json"].read_bytes()) != {"sha256": row["request_sha256"]}):
            raise AdjudicationError("raw finding state differs from sealed recon")
        if "adjudication_sha256" not in row:
            count = row.get("valid_finding_count", len(raw_findings))
            if type(count) is not int or count != len(raw_findings):
                raise AdjudicationError("valid count lacks desk evidence")
            return raw_findings
        recon = row["recon_evidence_bundle"]
        original = verify_bundle(recon)
        if (json.loads(original["manifest.json"].read_bytes()).get("head") != row["reviewed_head"]
                or original["worker-result.json"].read_bytes() != paths["worker-result.json"].read_bytes()
                or original["selected-request.json"].read_bytes() != paths["selected-request.json"].read_bytes()
                or json.loads(original["desk-mode.json"].read_bytes()) != {"enabled": True}):
            raise AdjudicationError("desk decision is bound to different recon evidence")
        value, raw = read_decision(paths["desk-adjudication.json"])
        if hashlib.sha256(raw).hexdigest() != row["adjudication_sha256"]:
            raise AdjudicationError("desk decision digest changed")
        result = actionable(value, row["reviewed_head"], recon, raw_findings)
        count = row.get("valid_finding_count")
        if type(count) is not int or count != len(result):
            raise AdjudicationError("valid finding count differs from sealed desk decisions")
        return result
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        raise AdjudicationError("desk evidence is unavailable or malformed") from exc
