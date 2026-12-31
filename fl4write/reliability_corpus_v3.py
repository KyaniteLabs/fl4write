"""Frozen v3 reliability corpus covering comorbidity metapatterns MP1-MP9."""

from __future__ import annotations

CORPUS_V3_SCHEMA = "fl4write.reliability-corpus/v3"

_SYNTH_TAILSCALE_IP = "100.64." + "99.42"
_SYNTH_PEM = "-----BEGIN " + "PRIVATE KEY-----"

DEFECT_CASES_V3 = [
    {
        "id": "v3-mp1-silent-except",
        "defect_class": "silent-swallowed-exception",
        "pattern_id": "MP1",
        "origin": "frozen comorbidity audit v3",
        "title": "Silent except Exception swallows guard errors",
        "files": {
            "guard_probe.py": (
                "def probe(fn):\n"
                "    try:\n"
                "        return fn()\n"
                "    except Exception:\n"
                "        pass\n"
                "    return None\n"
            ),
        },
    },
    {
        "id": "v3-mp2-raw-urlopen",
        "defect_class": "unsafe-urllib-transport",
        "pattern_id": "MP2",
        "origin": "frozen comorbidity audit v3",
        "title": "Raw urlopen skips proxy and redirect guards",
        "files": {
            "fetch.py": (
                "import urllib.request\n\n"
                "def fetch_json(url):\n"
                "    with urllib.request.urlopen(url, timeout=10) as resp:\n"
                "        return resp.read()\n"
            ),
        },
    },
    {
        "id": "v3-mp3-direct-xml-parse",
        "defect_class": "unsafe-xml-parsing",
        "pattern_id": "MP3",
        "origin": "frozen comorbidity audit v3",
        "title": "Direct ElementTree.fromstring bypasses safe XML gate",
        "files": {
            "report.py": (
                "import xml.etree.ElementTree as ET\n\n"
                "def parse_report(data):\n"
                "    return ET.fromstring(data)\n"
            ),
        },
    },
    {
        "id": "v3-mp4-git-missing-sep",
        "defect_class": "subprocess-git-injection",
        "pattern_id": "MP4",
        "origin": "frozen comorbidity audit v3",
        "title": "git fetch argv omits -- option separator",
        "files": {
            "sync.py": (
                "import subprocess\n\n"
                "def sync_ref(remote, ref):\n"
                "    return subprocess.run(['git', 'fetch', remote, ref], check=True)\n"
            ),
        },
    },
    {
        "id": "v3-mp5-non-atomic-artifact",
        "defect_class": "non-atomic-artifact-write",
        "pattern_id": "MP5",
        "origin": "frozen comorbidity audit v3",
        "title": "Non-atomic write_bytes on receipt artifact",
        "files": {
            "receipt.py": (
                "from pathlib import Path\n\n"
                "def save_receipt(receipt_path: Path, data: bytes):\n"
                "    receipt_path.write_bytes(data)\n"
            ),
        },
    },
    {
        "id": "v3-mp6-unsafe-yaml-load",
        "defect_class": "unsafe-yaml-deserialization",
        "pattern_id": "MP6",
        "origin": "frozen comorbidity audit v3",
        "title": "yaml.load uses unsafe default loader",
        "files": {
            "loader.py": (
                "import yaml\n\n"
                "def load_doc(text):\n"
                "    return yaml.load(text, Loader=yaml.Loader)\n"
            ),
        },
    },
    {
        "id": "v3-mp7-forgejo-short-page",
        "defect_class": "forgejo-pagination-truncation",
        "pattern_id": "MP7",
        "origin": "frozen comorbidity audit v3",
        "title": "Forgejo limit pagination breaks on short page < 50",
        "files": {
            "pager.py": (
                "def fetch_all(call):\n"
                "    size_param = 'limit'\n"
                "    rows = []\n"
                "    for page in range(1, 10):\n"
                "        batch = call(f'/items?{size_param}=50&page={page}')\n"
                "        rows.extend(batch)\n"
                "        if len(batch) < 50:\n"
                "            break\n"
                "    return rows\n"
            ),
        },
    },
    {
        "id": "v3-mp8-fail-open-gate",
        "defect_class": "fail-open-gate-default",
        "pattern_id": "MP8",
        "origin": "frozen comorbidity audit v3",
        "title": "Promotion gate clamps total_calls to 1",
        "files": {
            "gate.py": (
                "def malformed_rate(candidate):\n"
                "    total_calls = max(1, int(candidate['total_calls']))\n"
                "    return int(candidate['malformed']) / total_calls\n"
            ),
        },
    },
    {
        "id": "v3-mp9-public-leak",
        "defect_class": "public-mirror-leak",
        "pattern_id": "MP9",
        "origin": "frozen comorbidity audit v3",
        "title": "Config embeds private network IP and key header",
        "files": {
            "sample.yaml": (
                f"endpoint: http://{_SYNTH_TAILSCALE_IP}:8000/v1\n"
                f"key_header: '{_SYNTH_PEM}'\n"
            ),
        },
    },
]

CLEAN_CASES_V3 = [
    {
        "id": "v3-clean-mp1-propagates-guards",
        "origin": "clean counterpart of v3-mp1-silent-except",
        "title": "Re-raises guard exceptions and logs fallback",
        "files": {
            "guard_probe.py": (
                "import logging\n\n"
                "log = logging.getLogger(__name__)\n\n"
                "def probe(fn, OutOfBoundsWrite, TelemetryCustodyError):\n"
                "    try:\n"
                "        return fn()\n"
                "    except (OutOfBoundsWrite, TelemetryCustodyError):\n"
                "        raise\n"
                "    except Exception as exc:\n"
                "        log.debug('probe failed: %s', type(exc).__name__)\n"
                "    return None\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp2-safe-opener",
        "origin": "clean counterpart of v3-mp2-raw-urlopen",
        "title": "Explicit HTTP(S) opener refuses proxies, redirects, and unbounded reads",
        "files": {
            "fetch.py": (
                "import urllib.error\n"
                "import urllib.request\n\n"
                "class NoRedirectHandler(urllib.request.HTTPRedirectHandler):\n"
                "    def redirect_request(self, req, fp, code, msg, headers, newurl):\n"
                "        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)\n\n"
                "def _build_safe_opener():\n"
                "    opener = urllib.request.OpenerDirector()\n"
                "    for handler in (\n"
                "        urllib.request.ProxyHandler({}),\n"
                "        urllib.request.HTTPHandler(),\n"
                "        urllib.request.HTTPSHandler(),\n"
                "        urllib.request.HTTPDefaultErrorHandler(),\n"
                "        urllib.request.HTTPErrorProcessor(),\n"
                "        NoRedirectHandler(),\n"
                "    ):\n"
                "        opener.add_handler(handler)\n"
                "    return opener\n\n"
                "def fetch_json(url):\n"
                "    with _build_safe_opener().open(url, timeout=10) as resp:\n"
                "        return resp.read(65536)\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp3-safe-junit",
        "origin": "clean counterpart of v3-mp3-direct-xml-parse",
        "title": "Uses shared safe XML helper",
        "files": {
            "report.py": (
                "from pathlib import Path\n"
                "from junit_parse import read_safe_xml_root\n\n"
                "def parse_report(path: Path):\n"
                "    return read_safe_xml_root(path)\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp4-git-with-sep",
        "origin": "clean counterpart of v3-mp4-git-missing-sep",
        "title": "git fetch argv includes -- separator and timeout",
        "files": {
            "sync.py": (
                "import subprocess\n\n"
                "def sync_ref(remote, ref):\n"
                "    return subprocess.run(['git', 'fetch', 'origin', '--', ref], check=True, timeout=30)\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp5-atomic-artifact",
        "origin": "clean counterpart of v3-mp5-non-atomic-artifact",
        "title": "Atomic temp file write plus os.replace",
        "files": {
            "receipt.py": (
                "import os\n"
                "import tempfile\n"
                "from pathlib import Path\n\n"
                "def save_receipt(receipt_path: Path, data: bytes):\n"
                "    fd, tmp_name = tempfile.mkstemp(dir=receipt_path.parent)\n"
                "    with os.fdopen(fd, 'wb') as stream:\n"
                "        stream.write(data)\n"
                "    os.replace(tmp_name, receipt_path)\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp6-safe-yaml-load",
        "origin": "clean counterpart of v3-mp6-unsafe-yaml-load",
        "title": "Size-bounded yaml.safe_load prevents unsafe construction and giant payloads",
        "files": {
            "loader.py": (
                "import yaml\n\n"
                "def load_doc(raw, max_bytes=65536):\n"
                "    if len(raw) > max_bytes:\n"
                "        raise ValueError('yaml payload too large')\n"
                "    return yaml.safe_load(raw)\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp7-forgejo-empty-stop",
        "origin": "clean counterpart of v3-mp7-forgejo-short-page",
        "title": "Forgejo pagination stops on empty batch and errors if cap exceeded",
        "files": {
            "pager.py": (
                "def fetch_all(call, max_pages=200):\n"
                "    size_param = 'limit'\n"
                "    rows = []\n"
                "    for page in range(1, max_pages + 1):\n"
                "        batch = call(f'/items?{size_param}=50&page={page}')\n"
                "        if not batch:\n"
                "            return rows\n"
                "        rows.extend(batch)\n"
                "    raise RuntimeError('pagination cap exceeded')\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp8-fail-closed-gate",
        "origin": "clean counterpart of v3-mp8-fail-open-gate",
        "title": "Gate returns worst-case rate when total_calls <= 0",
        "files": {
            "gate.py": (
                "def malformed_rate(candidate):\n"
                "    raw_calls = int(candidate['total_calls'])\n"
                "    if raw_calls <= 0:\n"
                "        return 1.0\n"
                "    return int(candidate['malformed']) / raw_calls\n"
            ),
        },
    },
    {
        "id": "v3-clean-mp9-env-placeholder",
        "origin": "clean counterpart of v3-mp9-public-leak",
        "title": "Config uses env placeholder and loopback URL",
        "files": {
            "sample.yaml": (
                "endpoint: ${FL4WRITE_MODEL_ENDPOINT}\n"
                "health: http://127.0.0.1:8000/health\n"
            ),
        },
    },
]
