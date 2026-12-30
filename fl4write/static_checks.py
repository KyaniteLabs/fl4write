"""Deterministic static checks for FL4WRITE's nine comorbidity metapatterns (MP1-MP9)."""

from __future__ import annotations

import ast
import ipaddress
import re
from dataclasses import asdict, dataclass
from pathlib import Path

_ALLOW_RE = re.compile(r"#\s*fl4write:\s*allow-(MP[1-9])\b", re.IGNORECASE)
_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_OP_USER = "si" + "mon"
_PRIVATE_HOST = "nuc" + "box"
_MAC_HOST = _OP_USER + "s-mac"
_SINTER_DIR = "." + "sinter/"
_PEM_HEADER = "-----BEGIN " + "(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssh-user", re.compile(r"\bssh\s+" + _OP_USER + r"@", re.IGNORECASE)),
    ("private-host", re.compile(r"\b(?:" + _PRIVATE_HOST + r"|" + _MAC_HOST + r"(?:book-air|-mini)?|Mac\.lan)\b", re.IGNORECASE)),
    ("home-path", re.compile(r"/(?:home|Users)/" + _OP_USER + r"(?:/|\b)")),
    ("legacy-secret-store", re.compile(re.escape(_SINTER_DIR))),
    ("raw-pem", re.compile(_PEM_HEADER)),
)
_STATEFUL_NAME_RE = re.compile(r"(?:json|state|receipt|artifact|cert|ledger|pending)", re.IGNORECASE)
_GUARD_EXCEPTIONS = ("OutOfBoundsWrite", "TelemetryCustodyError")
_SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".venv", "venv", "node_modules"}
_TEXT_EXTS = {".py", ".sh", ".yaml", ".yml", ".json", ".toml", ".md", ".txt", ".cfg", ".ini"}
_NOQA_BLE_RE = re.compile(r"#\s*noqa:\s*[^#\n]*BLE001\s*(?:—|--|-|:)\s*\S", re.IGNORECASE)


@dataclass(frozen=True)
class StaticFinding:
    """One deterministic MP1-MP9 finding."""

    pattern_id: str
    severity: str
    path: str
    line: int
    message: str
    symbol: str = ""

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def _is_suppressed(lines: list[str], lineno: int, pattern_id: str) -> bool:
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines):
            if any(m.group(1).upper() == pattern_id for m in _ALLOW_RE.finditer(lines[idx])):
                return True
    return False


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))

def _name_in_expr(node: ast.AST | None, names: tuple[str, ...]) -> bool:
    return node is not None and any(
        (isinstance(sub, ast.Name) and sub.id in names)
        or (isinstance(sub, ast.Attribute) and sub.attr in names)
        for sub in ast.walk(node)
    )


def _is_exception_handler(handler: ast.ExceptHandler) -> bool:
    return isinstance(handler.type, ast.Name) and handler.type.id == "Exception"


def _is_pass_only(body: list[ast.stmt]) -> bool:
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis


def _has_raise(body: list[ast.stmt]) -> bool:
    return any(isinstance(sub, ast.Raise) for stmt in body for sub in ast.walk(stmt))


def _safe_yaml_loaders(tree: ast.AST) -> set[str]:
    loaders = {"SafeLoader", "CSafeLoader", "FullLoader"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                if _attr_chain(base).endswith("SafeLoader"):
                    loaders.add(node.name)
    return loaders


def _check_mp1(tree: ast.AST, lines: list[str], rel: str, sym_map: dict[int, str]) -> list[StaticFinding]:
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        guards_preserved = any(_name_in_expr(h.type, _GUARD_EXCEPTIONS) for h in node.handlers)
        for h in node.handlers:
            if not _is_exception_handler(h) or _is_suppressed(lines, h.lineno, "MP1"):
                continue
            line_text = lines[h.lineno - 1] if 0 <= h.lineno - 1 < len(lines) else ""
            if _is_pass_only(h.body):
                out.append(StaticFinding(
                    "MP1", "Major", rel, h.lineno,
                    "silent except Exception: pass swallows faults without logging or re-raising",
                    sym_map.get(h.lineno, ""),
                ))
            elif not guards_preserved and not _has_raise(h.body) and not _NOQA_BLE_RE.search(line_text):
                out.append(StaticFinding(
                    "MP1", "Major", rel, h.lineno,
                    "broad except Exception omits OutOfBoundsWrite/TelemetryCustodyError re-raise",
                    sym_map.get(h.lineno, ""),
                ))
    return out


def _has_empty_proxy_handler(call: ast.Call) -> bool:
    for arg in call.args:
        if isinstance(arg, ast.Call) and _attr_chain(arg.func).endswith("ProxyHandler"):
            if arg.args and isinstance(arg.args[0], ast.Dict) and not arg.args[0].keys:
                return True
    return False


def _has_no_redirect(call: ast.Call) -> bool:
    for arg in call.args:
        if isinstance(arg, ast.Call) and "Redirect" in _attr_chain(arg.func):
            return True
    return False


def _check_mp2(tree: ast.AST, lines: list[str], rel: str, sym_map: dict[int, str]) -> list[StaticFinding]:
    if rel.endswith("http_client.py"):
        return []
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _is_suppressed(lines, node.lineno, "MP2"):
            continue
        chain = _attr_chain(node.func)
        if chain in ("urllib.request.urlopen", "request.urlopen"):
            out.append(StaticFinding(
                "MP2", "Critical", rel, node.lineno,
                "raw urllib.request.urlopen bypasses http_client no-redirect/proxy hardening",
                sym_map.get(node.lineno, ""),
            ))
        elif chain in ("urllib.request.build_opener", "request.build_opener"):
            if not (_has_empty_proxy_handler(node) and _has_no_redirect(node)):
                out.append(StaticFinding(
                    "MP2", "Critical", rel, node.lineno,
                    "build_opener missing ProxyHandler({}) and no-redirect handler",
                    sym_map.get(node.lineno, ""),
                ))
    return out


def _check_mp3(tree: ast.AST, lines: list[str], rel: str, sym_map: dict[int, str]) -> list[StaticFinding]:
    if rel.endswith("junit_parse.py"):
        return []
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _is_suppressed(lines, node.lineno, "MP3"):
            continue
        chain = _attr_chain(node.func)
        if chain in ("ET.parse", "ET.fromstring", "ElementTree.parse", "ElementTree.fromstring",
                     "xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring"):
            out.append(StaticFinding(
                "MP3", "Critical", rel, node.lineno,
                f"direct XML parse {chain} bypasses junit_parse safe XML validation",
                sym_map.get(node.lineno, ""),
            ))
    return out


def _git_missing_separator(call: ast.Call) -> bool:
    if not call.args or not isinstance(call.args[0], (ast.List, ast.Tuple)):
        return False
    elts = [e.value for e in call.args[0].elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    if len(elts) >= 2 and elts[0] == "git" and elts[1] in ("fetch", "push"):
        return "--" not in elts
    return False


def _check_mp4(tree: ast.AST, lines: list[str], rel: str, sym_map: dict[int, str]) -> list[StaticFinding]:
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _is_suppressed(lines, node.lineno, "MP4"):
            continue
        chain = _attr_chain(node.func)
        if chain.startswith("subprocess.") and any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            out.append(StaticFinding(
                "MP4", "Critical", rel, node.lineno,
                "subprocess call with shell=True risks command injection",
                sym_map.get(node.lineno, ""),
            ))
        elif _git_missing_separator(node):
            out.append(StaticFinding(
                "MP4", "Critical", rel, node.lineno,
                "git fetch/push argv omits '--' option separator before remote/ref arguments",
                sym_map.get(node.lineno, ""),
            ))
    return out


def _check_mp5(tree: ast.AST, lines: list[str], rel: str, sym_map: dict[int, str]) -> list[StaticFinding]:
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _is_suppressed(lines, node.lineno, "MP5"):
            continue
        chain = _attr_chain(node.func)
        if chain in ("tempfile.mktemp", "mktemp"):
            out.append(StaticFinding(
                "MP5", "Major", rel, node.lineno,
                "tempfile.mktemp is race-prone; use mkstemp or NamedTemporaryFile",
                sym_map.get(node.lineno, ""),
            ))
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("write_text", "write_bytes"):
            target_text = ast.unparse(node.func.value)
            if _STATEFUL_NAME_RE.search(target_text):
                out.append(StaticFinding(
                    "MP5", "Major", rel, node.lineno,
                    f"non-atomic {node.func.attr} on stateful artifact target ({target_text[:40]})",
                    sym_map.get(node.lineno, ""),
                ))
    return out


def _check_mp6(tree: ast.AST, lines: list[str], rel: str, sym_map: dict[int, str]) -> list[StaticFinding]:
    safe_loaders = _safe_yaml_loaders(tree)
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _is_suppressed(lines, node.lineno, "MP6"):
            continue
        chain = _attr_chain(node.func)
        if chain == "yaml.load":
            loader_kw = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
            loader_name = _attr_chain(loader_kw).split(".")[-1] if loader_kw is not None else ""
            if loader_name not in safe_loaders:
                out.append(StaticFinding(
                    "MP6", "Critical", rel, node.lineno,
                    "yaml.load without SafeLoader subclass allows unsafe deserialization",
                    sym_map.get(node.lineno, ""),
                ))
        elif chain in ("eval", "exec"):
            out.append(StaticFinding(
                "MP6", "Critical", rel, node.lineno,
                f"dynamic code execution via {chain}() is prohibited in runtime code",
                sym_map.get(node.lineno, ""),
            ))
    return out


def _check_mp7(source: str, tree: ast.AST, lines: list[str], rel: str) -> list[StaticFinding]:
    if "limit" not in source and "page_size_param" not in source:
        return []
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1 or not isinstance(node.ops[0], ast.Lt):
            continue
        if _is_suppressed(lines, node.lineno, "MP7"):
            continue
        if not (isinstance(node.left, ast.Call) and _attr_chain(node.left.func) == "len"):
            continue
        rhs = node.comparators[0]
        is_short = (isinstance(rhs, ast.Constant) and rhs.value == 50) or (
            isinstance(rhs, ast.Name) and rhs.id == "short_page"
        )
        if is_short:
            out.append(StaticFinding(
                "MP7", "Major", rel, node.lineno,
                "Forgejo/Gitea pagination must stop on empty batch, not short-page heuristic",
            ))
    return out


def _check_mp8(tree: ast.AST, lines: list[str], rel: str, sym_map: dict[int, str]) -> list[StaticFinding]:
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if _is_suppressed(lines, getattr(node, "lineno", 0), "MP8"):
            continue
        if isinstance(node, ast.Call) and _attr_chain(node.func) == "max" and len(node.args) == 2:
            first = node.args[0]
            if isinstance(first, ast.Constant) and first.value == 1 and "total_calls" in ast.unparse(node.args[1]):
                out.append(StaticFinding(
                    "MP8", "Critical", rel, node.lineno,
                    "max(1, total_calls) fails open on zero/negative call count",
                    sym_map.get(node.lineno, ""),
                ))
        elif isinstance(node, ast.If) and "POLICY_ENV" in ast.unparse(node.test):
            if any(isinstance(s, ast.Return) and isinstance(s.value, ast.Constant) and s.value.value is False
                   for s in node.body):
                out.append(StaticFinding(
                    "MP8", "Critical", rel, node.lineno,
                    "missing policy env fails open (returns False instead of refusing)",
                    sym_map.get(node.lineno, ""),
                ))
    return out


def _check_mp9(lines: list[str], rel: str) -> list[StaticFinding]:
    if rel.endswith("tests/test_public_leak_guard.py"):
        return []
    out: list[StaticFinding] = []
    for idx, line in enumerate(lines, 1):
        if _is_suppressed(lines, idx, "MP9"):
            continue
        for m in _IPV4_RE.finditer(line):
            literal = m.group(1)
            if literal == ("100.64." + "0.0") and line[m.end():m.end() + 3] == "/10":
                continue
            try:
                if ipaddress.ip_address(literal) in _TAILSCALE_NET:
                    out.append(StaticFinding("MP9", "Critical", rel, idx, f"private network IP leak: {literal}"))
            except ValueError:
                continue
        for label, pat in _LEAK_PATTERNS:
            if pat.search(line):
                out.append(StaticFinding("MP9", "Critical", rel, idx, f"public-mirror leak ({label})"))
    return out


def _symbol_map(tree: ast.AST) -> dict[int, str]:
    mapping: dict[int, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            for ln in range(node.lineno, end + 1):
                mapping[ln] = node.name
    return mapping


def scan_text(text: str, rel_path: str, *, code_checks: bool = True) -> list[StaticFinding]:
    """Scan in-memory source text for MP1-MP9 (MP9 runs on all text files)."""
    lines = text.splitlines()
    findings = _check_mp9(lines, rel_path)
    if not code_checks or not rel_path.endswith(".py"):
        return findings
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return findings
    sym_map = _symbol_map(tree)
    findings.extend(_check_mp1(tree, lines, rel_path, sym_map))
    findings.extend(_check_mp2(tree, lines, rel_path, sym_map))
    findings.extend(_check_mp3(tree, lines, rel_path, sym_map))
    findings.extend(_check_mp4(tree, lines, rel_path, sym_map))
    findings.extend(_check_mp5(tree, lines, rel_path, sym_map))
    findings.extend(_check_mp6(tree, lines, rel_path, sym_map))
    findings.extend(_check_mp7(text, tree, lines, rel_path))
    findings.extend(_check_mp8(tree, lines, rel_path, sym_map))
    return sorted(findings, key=lambda f: (f.pattern_id, f.path, f.line, f.message))


def scan_file(path: Path, rel_path: str | None = None, *, code_checks: bool = True) -> list[StaticFinding]:
    """Read and scan one file for MP1-MP9 findings."""
    rel = rel_path if rel_path is not None else path.as_posix()
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if b"\0" in raw:
        return []
    return scan_text(raw.decode("utf-8", errors="ignore"), rel, code_checks=code_checks)


def scan_repo(
    root: Path,
    *,
    include_tests_code: bool = False,
    patterns: set[str] | None = None,
) -> list[StaticFinding]:
    """Recursively scan a directory tree for MP1-MP9 findings."""
    findings: list[StaticFinding] = []
    root_res = root.resolve()
    for path in sorted(root_res.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel_parts = path.relative_to(root_res).parts
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        rel = path.relative_to(root_res).as_posix()
        if path.suffix.lower() not in _TEXT_EXTS and not path.name.endswith(".yaml"):
            continue
        in_tests = "tests" in rel_parts
        run_code = path.suffix == ".py" and (include_tests_code or not in_tests)
        for item in scan_file(path, rel, code_checks=run_code):
            if patterns is None or item.pattern_id in patterns:
                findings.append(item)
    return sorted(findings, key=lambda f: (f.pattern_id, f.path, f.line, f.message))
