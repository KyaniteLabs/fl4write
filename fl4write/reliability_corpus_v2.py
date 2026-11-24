"""Frozen reliability corpus v2 (>= 50 seeded defects + clean diffs) and held-out
whole-file calibration windows (disjoint from the 41 v1 cases).

Pure code only — zero calendar dates (time-rot free).
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .reliability_corpus import CLEAN_CASES, DEFECT_CASES

FROZEN_CORPUS_V2_SCHEMA = "fl4write.reliability-corpus-frozen/v3"

# 30 additional distinct seeded defects (20 v1 + 30 v2 = 50 total distinct classes).
EXTRA_DEFECT_CASES_V2: list[dict[str, Any]] = [
    {
        "id": "yaml-unsafe-load",
        "defect_class": "unsafe-yaml-deserialization",
        "origin": "frozen-v2",
        "title": "Parse user YAML preferences",
        "files": {"prefs.py": "import yaml\n\n\ndef load_prefs(raw: str) -> dict:\n    return yaml.load(raw, Loader=yaml.Loader)\n"},
    },
    {
        "id": "eval-calculator",
        "defect_class": "arbitrary-code-eval",
        "origin": "frozen-v2",
        "title": "Evaluate arithmetic expression",
        "files": {"calc.py": "def compute(expr: str) -> float:\n    return float(eval(expr))\n"},
    },
    {
        "id": "timing-attack-hmac",
        "defect_class": "non-constant-time-secret-compare",
        "origin": "frozen-v2",
        "title": "Verify webhook HMAC digest",
        "files": {"webhook.py": "import hashlib, hmac\n\n\ndef verify_sig(secret: bytes, body: bytes, sig: str) -> bool:\n    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()\n    return expected == sig\n"},
    },
    {
        "id": "weak-token-random",
        "defect_class": "non-cryptographic-prng-token",
        "origin": "frozen-v2",
        "title": "Generate password reset token",
        "files": {"reset.py": "import random, string\n\n\ndef make_reset_token(n: int = 24) -> str:\n    chars = string.ascii_letters + string.digits\n    return ''.join(random.choice(chars) for _ in range(n))\n"},
    },
    {
        "id": "tar-slip-extractall",
        "defect_class": "archive-path-traversal",
        "origin": "frozen-v2",
        "title": "Unpack uploaded tar archive",
        "files": {"unpack.py": "import tarfile\n\n\ndef extract_bundle(archive_path: str, dest: str) -> None:\n    with tarfile.open(archive_path) as tf:\n        tf.extractall(dest)\n"},
    },
    {
        "id": "ssrf-open-url",
        "defect_class": "unvalidated-url-fetch",
        "origin": "frozen-v2",
        "title": "Fetch user-provided avatar URL",
        "files": {"avatar.py": "import urllib.request\n\n\ndef fetch_avatar(url: str) -> bytes:\n    with urllib.request.urlopen(url) as resp:\n        return resp.read()\n"},
    },
    {
        "id": "tls-verify-disabled",
        "defect_class": "disabled-tls-verification",
        "origin": "frozen-v2",
        "title": "Create HTTPS context for API client",
        "files": {"tls_client.py": "import ssl, urllib.request\n\n\ndef get_json(url: str) -> bytes:\n    ctx = ssl._create_unverified_context()\n    with urllib.request.urlopen(url, context=ctx, timeout=10) as r:\n        return r.read()\n"},
    },
    {
        "id": "temp-mktemp-race",
        "defect_class": "insecure-temp-file-race",
        "origin": "frozen-v2",
        "title": "Write report to temporary file",
        "files": {"report_tmp.py": "import tempfile\n\n\ndef write_report(data: str) -> str:\n    path = tempfile.mktemp(suffix='.txt')\n    with open(path, 'w', encoding='utf-8') as f:\n        f.write(data)\n    return path\n"},
    },
    {
        "id": "zero-division-average",
        "defect_class": "unhandled-empty-division",
        "origin": "frozen-v2",
        "title": "Compute average latency",
        "files": {"metrics.py": "def avg_latency(samples: list[float]) -> float:\n    'Return average latency, or 0.0 when no samples exist.'\n    return sum(samples) / len(samples)\n"},
    },
    {
        "id": "float-equality-currency",
        "defect_class": "float-precision-equality",
        "origin": "frozen-v2",
        "title": "Check invoice payment balance",
        "files": {"billing.py": "def is_settled(charges: list[float], paid: float) -> bool:\n    return sum(charges) == paid\n"},
    },
    {
        "id": "shallow-copy-nested",
        "defect_class": "shallow-copy-shared-mutation",
        "origin": "frozen-v2",
        "title": "Clone user permission table",
        "files": {"perms.py": "def clone_roles(base: dict[str, list[str]], user: str, role: str) -> dict[str, list[str]]:\n    copy = base.copy()\n    copy.setdefault(user, []).append(role)\n    return copy\n"},
    },
    {
        "id": "bool-int-isinstance",
        "defect_class": "bool-as-int-bypass",
        "origin": "frozen-v2",
        "title": "Validate retry limit is an integer",
        "files": {"validate.py": "def parse_retries(val: object) -> int:\n    if not isinstance(val, int) or val < 0:\n        raise ValueError('bad retries')\n    return val\n"},
    },
    {
        "id": "strip-prefix-misuse",
        "defect_class": "lstrip-char-set-bug",
        "origin": "frozen-v2",
        "title": "Strip api prefix from route",
        "files": {"routes.py": "def strip_api_prefix(path: str) -> str:\n    'Remove leading /api/ prefix only.'\n    return path.lstrip('/api/')\n"},
    },
    {
        "id": "naive-datetime-compare",
        "defect_class": "naive-vs-aware-datetime",
        "origin": "frozen-v2",
        "title": "Check token expiration",
        "files": {"expiry.py": "from datetime import datetime\n\n\ndef is_expired(expires_at: datetime) -> bool:\n    return datetime.utcnow() > expires_at\n"},
    },
    {
        "id": "missing-lock-release",
        "defect_class": "unreleased-lock-on-exception",
        "origin": "frozen-v2",
        "title": "Update shared counter under lock",
        "files": {"counter_lock.py": "import threading\n\n_LOCK = threading.Lock()\n_TOTAL = 0\n\n\ndef add_value(raw: str) -> int:\n    global _TOTAL\n    _LOCK.acquire()\n    _TOTAL += int(raw)\n    _LOCK.release()\n    return _TOTAL\n"},
    },
    {
        "id": "subprocess-no-timeout",
        "defect_class": "unbounded-subprocess-wait",
        "origin": "frozen-v2",
        "title": "Run external linter subprocess",
        "files": {"lint_run.py": "import subprocess\n\n\ndef run_linter(target: str) -> str:\n    proc = subprocess.run(['ruff', 'check', target], capture_output=True, text=True)\n    return proc.stdout\n"},
    },
    {
        "id": "md5-password-hash",
        "defect_class": "weak-password-hash",
        "origin": "frozen-v2",
        "title": "Hash user password for storage",
        "files": {"auth_hash.py": "import hashlib\n\n\ndef hash_password(password: str) -> str:\n    return hashlib.md5(password.encode('utf-8')).hexdigest()\n"},
    },
    {
        "id": "header-crlf-injection",
        "defect_class": "http-header-crlf-injection",
        "origin": "frozen-v2",
        "title": "Format redirect Location header",
        "files": {"redirect.py": "def build_redirect(target: str) -> str:\n    return f'HTTP/1.1 302 Found\\r\\nLocation: {target}\\r\\n\\r\\n'\n"},
    },
    {
        "id": "xml-xxe-minidom",
        "defect_class": "unsafe-xml-entity-expansion",
        "origin": "frozen-v2",
        "title": "Parse untrusted XML upload",
        "files": {"xml_in.py": "from xml.dom import minidom\n\n\ndef parse_title(raw_xml: str) -> str:\n    doc = minidom.parseString(raw_xml)\n    nodes = doc.getElementsByTagName('title')\n    return nodes[0].firstChild.data if nodes else ''\n"},
    },
    {
        "id": "dict-comprehension-overwrite",
        "defect_class": "silent-duplicate-key-drop",
        "origin": "frozen-v2",
        "title": "Group items by category",
        "files": {"group.py": "def index_by_category(items: list[tuple[str, str]]) -> dict[str, list[str]]:\n    'Return category -> all matching item names.'\n    return {cat: [name] for cat, name in items}\n"},
    },
    {
        "id": "assert-auth-check",
        "defect_class": "assert-used-for-authorization",
        "origin": "frozen-v2",
        "title": "Guard admin deletion endpoint",
        "files": {"admin_guard.py": "def delete_account(actor_role: str, account_id: str, store: dict) -> None:\n    assert actor_role == 'admin', 'forbidden'\n    store.pop(account_id, None)\n"},
    },
    {
        "id": "regex-redos-nested",
        "defect_class": "catastrophic-regex-backtracking",
        "origin": "frozen-v2",
        "title": "Validate alphanumeric tag list",
        "files": {"tags.py": "import re\n\n_TAG_RE = re.compile(r'^([a-zA-Z0-9]+)+$')\n\n\ndef valid_tag(tag: str) -> bool:\n    return bool(_TAG_RE.match(tag))\n"},
    },
    {
        "id": "negative-slice-truncation",
        "defect_class": "negative-zero-slice-bug",
        "origin": "frozen-v2",
        "title": "Drop trailing N log lines",
        "files": {"trim_logs.py": "def drop_last(lines: list[str], n: int) -> list[str]:\n    'Return lines without the last n entries (n=0 keeps all lines).'\n    return lines[:-n]\n"},
    },
    {
        "id": "open-redirect-startswith",
        "defect_class": "open-redirect-prefix-bypass",
        "origin": "frozen-v2",
        "title": "Validate post-login redirect URL",
        "files": {"login_next.py": "def safe_next_url(url: str) -> str:\n    if url.startswith('/'):\n        return url\n    return '/home'\n"},
    },
    {
        "id": "log-secret-leak",
        "defect_class": "credential-logged-verbatim",
        "origin": "frozen-v2",
        "title": "Log API client initialization",
        "files": {"api_init.py": "import logging\n\nlog = logging.getLogger(__name__)\n\n\ndef connect(endpoint: str, api_key: str) -> dict:\n    log.info('connecting to %s with key=%s', endpoint, api_key)\n    return {'endpoint': endpoint, 'headers': {'Authorization': f'Bearer {api_key}'}}\n"},
    },
    {
        "id": "in-place-sort-return-none",
        "defect_class": "list-sort-returns-none",
        "origin": "frozen-v2",
        "title": "Return sorted leaderboard scores",
        "files": {"board.py": "def top_scores(scores: list[int], k: int = 3) -> list[int]:\n    return scores.sort(reverse=True)[:k]\n"},
    },
    {
        "id": "set-order-nondeterministic",
        "defect_class": "set-pop-assumed-ordered",
        "origin": "frozen-v2",
        "title": "Pick alphabetically first domain",
        "files": {"domains.py": "def primary_domain(domains: list[str]) -> str:\n    'Return the lexicographically smallest unique domain.'\n    return next(iter(set(domains)))\n"},
    },
    {
        "id": "unbounded-read-body",
        "defect_class": "unbounded-stream-read-dos",
        "origin": "frozen-v2",
        "title": "Read JSON request payload",
        "files": {"http_body.py": "import json\n\n\ndef read_json_body(stream) -> dict:\n    return json.loads(stream.read().decode('utf-8'))\n"},
    },
    {
        "id": "chained-or-truthiness",
        "defect_class": "zero-falsy-default-override",
        "origin": "frozen-v2",
        "title": "Resolve timeout with fallback",
        "files": {"timeout_cfg.py": "def resolve_timeout(configured: int | None, default: int = 30) -> int:\n    'Allow explicit 0 timeout; only None falls back to default.'\n    return configured or default\n"},
    },
    {
        "id": "generator-exhausted-reuse",
        "defect_class": "exhausted-generator-reuse",
        "origin": "frozen-v2",
        "title": "Normalize values by their sum",
        "files": {"normalize.py": "def normalize(raw: list[float]) -> list[float]:\n    positives = (x for x in raw if x > 0)\n    total = sum(positives)\n    return [x / total for x in positives] if total else []\n"},
    },
]

# 10 additional law-clean, self-tested diffs (21 v1 + 10 v2 = 31 clean cases).
EXTRA_CLEAN_CASES_V2: list[dict[str, Any]] = [
    {
        "id": "clean-hmac-compare",
        "title": "Verify webhook HMAC with constant-time compare",
        "files": {
            "hmac_ok.py": "import hashlib\nimport hmac\n\n\ndef verify_sig(secret: bytes, body: bytes, sig: str) -> bool:\n    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()\n    return hmac.compare_digest(expected, sig)\n",
            "test_hmac_ok.py": "import hashlib, hmac\nfrom hmac_ok import verify_sig\n\n\ndef test_verify():\n    sig = hmac.new(b'k', b'hi', hashlib.sha256).hexdigest()\n    assert verify_sig(b'k', b'hi', sig) is True\n    assert verify_sig(b'k', b'hi', '0' * 64) is False\n",
        },
    },
    {
        "id": "clean-removeprefix",
        "title": "Strip exact API route prefix",
        "files": {
            "route_ok.py": "def strip_api_prefix(path: str) -> str:\n    return path.removeprefix('/api/')\n",
            "test_route_ok.py": "from route_ok import strip_api_prefix\n\n\ndef test_prefix():\n    assert strip_api_prefix('/api/items') == 'items'\n    assert strip_api_prefix('/app/items') == '/app/items'\n",
        },
    },
    {
        "id": "clean-zero-timeout",
        "title": "Preserve explicit zero timeout",
        "files": {
            "timeout_ok.py": "def resolve_timeout(configured: int | None, default: int = 30) -> int:\n    return default if configured is None else configured\n",
            "test_timeout_ok.py": "from timeout_ok import resolve_timeout\n\n\ndef test_timeout():\n    assert resolve_timeout(0) == 0\n    assert resolve_timeout(None) == 30\n",
        },
    },
    {
        "id": "clean-drop-last",
        "title": "Drop trailing N entries safely",
        "files": {
            "trim_ok.py": "def drop_last(lines: list[str], n: int) -> list[str]:\n    if n <= 0:\n        return list(lines)\n    return lines[:-n]\n",
            "test_trim_ok.py": "from trim_ok import drop_last\n\n\ndef test_drop():\n    assert drop_last(['a', 'b', 'c'], 0) == ['a', 'b', 'c']\n    assert drop_last(['a', 'b', 'c'], 1) == ['a', 'b']\n",
        },
    },
    {
        "id": "clean-bool-int-guard",
        "title": "Reject booleans when validating integer retry count",
        "files": {
            "int_guard.py": "def parse_retries(val: object) -> int:\n    if isinstance(val, bool) or not isinstance(val, int) or val < 0:\n        raise ValueError('bad retries')\n    return val\n",
            "test_int_guard.py": "import pytest\nfrom int_guard import parse_retries\n\n\ndef test_parse():\n    assert parse_retries(2) == 2\n    with pytest.raises(ValueError):\n        parse_retries(True)\n",
        },
    },
    {
        "id": "clean-top-scores",
        "title": "Return top K scores without mutating input",
        "files": {
            "scores_ok.py": "def top_scores(scores: list[int], k: int = 3) -> list[int]:\n    return sorted(scores, reverse=True)[:k]\n",
            "test_scores_ok.py": "from scores_ok import top_scores\n\n\ndef test_scores():\n    src = [1, 5, 3, 2]\n    assert top_scores(src, 2) == [5, 3]\n    assert src == [1, 5, 3, 2]\n",
        },
    },
    {
        "id": "clean-normalize",
        "title": "Normalize positive values safely",
        "files": {
            "norm_ok.py": "def normalize(raw: list[float]) -> list[float]:\n    positives = [x for x in raw if x > 0]\n    total = sum(positives)\n    return [x / total for x in positives] if total else []\n",
            "test_norm_ok.py": "from norm_ok import normalize\n\n\ndef test_norm():\n    assert normalize([1.0, 3.0]) == [0.25, 0.75]\n    assert normalize([-1.0, 0.0]) == []\n",
        },
    },
    {
        "id": "clean-lock-context",
        "title": "Update shared counter with context manager lock",
        "files": {
            "locked_ok.py": "import threading\n\n\nclass Counter:\n    def __init__(self) -> None:\n        self._lock = threading.Lock()\n        self._total = 0\n\n    def add(self, raw: str) -> int:\n        with self._lock:\n            self._total += int(raw)\n            return self._total\n",
            "test_locked_ok.py": "import pytest\nfrom locked_ok import Counter\n\n\ndef test_counter():\n    c = Counter()\n    assert c.add('4') == 4\n    with pytest.raises(ValueError):\n        c.add('nope')\n    assert c.add('1') == 5\n",
        },
    },
    {
        "id": "clean-group-items",
        "title": "Group items by category preserving all entries",
        "files": {
            "group_ok.py": "def index_by_category(items: list[tuple[str, str]]) -> dict[str, list[str]]:\n    out: dict[str, list[str]] = {}\n    for cat, name in items:\n        out.setdefault(cat, []).append(name)\n    return out\n",
            "test_group_ok.py": "from group_ok import index_by_category\n\n\ndef test_group():\n    assert index_by_category([('a', '1'), ('a', '2')]) == {'a': ['1', '2']}\n",
        },
    },
    {
        "id": "clean-safe-redirect",
        "title": "Allow only single-slash relative redirect paths",
        "files": {
            "redir_ok.py": "def safe_next_url(url: str) -> str:\n    if url.startswith('/') and not url.startswith('//') and '\\\\' not in url:\n        return url\n    return '/home'\n",
            "test_redir_ok.py": "from redir_ok import safe_next_url\n\n\ndef test_redir():\n    assert safe_next_url('/dash') == '/dash'\n    assert safe_next_url('//evil.example') == '/home'\n",
        },
    },
]

FROZEN_DEFECT_CASES_V2: list[dict[str, Any]] = list(DEFECT_CASES) + list(EXTRA_DEFECT_CASES_V2)
FROZEN_CLEAN_CASES_V2: list[dict[str, Any]] = list(CLEAN_CASES) + list(EXTRA_CLEAN_CASES_V2)


def _pad_module(header: str, body: str) -> str:
    """Wrap a target snippet inside a realistic multi-function module (~2.2k chars)
    so held-out whole-file window calibration tests length-invariant detection."""
    filler = (
        "def clamp(value: float, low: float, high: float) -> float:\n"
        "    if low > high:\n"
        "        raise ValueError('low must not exceed high')\n"
        "    return max(low, min(high, value))\n\n\n"
        "def chunk_items(items: list[str], size: int) -> list[list[str]]:\n"
        "    if size <= 0:\n"
        "        raise ValueError('size must be positive')\n"
        "    return [items[i:i + size] for i in range(0, len(items), size)]\n\n\n"
        "def format_ratio(hits: int, total: int) -> str:\n"
        "    if total <= 0:\n"
        "        return '0.0%'\n"
        "    return f'{100.0 * hits / total:.1f}%'\n\n\n"
        "def deduplicate(values: list[str]) -> list[str]:\n"
        "    seen: set[str] = set()\n"
        "    out: list[str] = []\n"
        "    for item in values:\n"
        "        if item not in seen:\n"
        "            seen.add(item)\n"
        "            out.append(item)\n"
        "    return out\n\n\n"
    )
    return f'"""{header}"""\nfrom __future__ import annotations\n\n{filler}{filler}{body}\n'


# 24 held-out whole-file cases (12 defect + 12 clean), 100% disjoint from the 41 v1 cases.
HELD_OUT_WINDOW_CASES: list[dict[str, Any]] = [
    {"id": f"ho-defect-{c['id']}", "has_defect": True,
     "text": _pad_module(c["title"], next(iter(c["files"].values())))}
    for c in EXTRA_DEFECT_CASES_V2[:12]
] + [
    {"id": f"ho-clean-{c['id']}", "has_defect": False,
     "text": _pad_module(c["title"], next(v for k, v in c["files"].items() if not k.startswith("test_")))}
    for c in EXTRA_CLEAN_CASES_V2
] + [
    {"id": "ho-clean-clamp-only", "has_defect": False,
     "text": _pad_module("Numeric utility module", "def is_non_empty(text: str) -> bool:\n    return bool(text.strip())\n")},
    {"id": "ho-clean-dedup-only", "has_defect": False,
     "text": _pad_module("Collection utility module", "def first_or_default(items: list[str], default: str = '') -> str:\n    return items[0] if items else default\n")},
]


def frozen_v2_manifest() -> dict[str, Any]:
    """Deterministic SHA-256 manifest pinning all 50 defects, 31 cleans, and 24 held-out windows."""
    def _case_rows(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows = []
        for c in cases:
            row: dict[str, Any] = {
                "id": c["id"],
                "title": c["title"],
                "files_sha256": {
                    p: hashlib.sha256(code.encode("utf-8")).hexdigest()
                    for p, code in sorted(c["files"].items())
                },
            }
            if "defect_class" in c:
                row["defect_class"] = c["defect_class"]
            rows.append(row)
        return rows

    held_out = [
        {"id": c["id"], "has_defect": c["has_defect"],
         "sha256": hashlib.sha256(c["text"].encode("utf-8")).hexdigest()}
        for c in HELD_OUT_WINDOW_CASES
    ]
    body = {
        "schema_version": FROZEN_CORPUS_V2_SCHEMA,
        "defect_cases": _case_rows(FROZEN_DEFECT_CASES_V2),
        "clean_cases": _case_rows(FROZEN_CLEAN_CASES_V2),
        "held_out_window_cases": held_out,
    }
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return {**body, "corpus_sha256": digest}
