"""Deterministic static checks for FL4WRITE's nine comorbidity metapatterns (MP1-MP9)."""

from __future__ import annotations

import ast
import ipaddress
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from .static_checks_ast import (
    AstContext,
    attr_chain,
    build_import_aliases,
    check_mp1,
    check_mp2,
    check_mp3,
    check_mp4,
    check_mp5,
    check_mp6,
)

# Require an explicit reason after the pattern id: a separator, then text that
# contains a letter (no bare, empty, digit- or punctuation-only suppressions).
_ALLOW_RE = re.compile(
    r"#\s*fl4write:\s*allow-(MP[1-9])(?:\s*[:—-]\s*(?=.*[^\W\d_])\S.*|\s+\(\s*(?=[^)]*[^\W\d_])[^)]+\))",
    re.IGNORECASE,
)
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
    ("home-path", re.compile(r"/(?:home|Users)/" + _OP_USER + r"[A-Za-z0-9._-]*(?:/|\b)")),
    ("legacy-secret-store", re.compile(re.escape(_SINTER_DIR))),
    ("raw-pem", re.compile(_PEM_HEADER)),
)
_SKIP_DIRS = {
    ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".venv", "venv", "node_modules", "mutants", ".hypothesis", "dist", "build",
}
_BINARY_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".svg", ".pdf",
    ".zip", ".gz", ".tar", ".bz2", ".xz", ".whl", ".egg", ".pyc", ".pyo",
    ".so", ".dylib", ".dll", ".exe", ".bin", ".wasm", ".mp4", ".mp3", ".wav",
    ".woff", ".woff2", ".ttf", ".eot", ".sqlite", ".sqlite3", ".db", ".lock",
})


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


def is_scannable_rel_path(rel_path: str) -> bool:
    """Return True for non-binary paths (covers .env, .conf, .xml, extensionless)."""
    suffix = Path(rel_path).suffix.lower()
    return suffix not in _BINARY_EXTS


def _is_suppressed(lines: list[str], lineno: int, pattern_id: str) -> bool:
    """A waiver is a COMMENT: `# fl4write: allow-MPn: reason` on the line or the
    one above. The regex lane (non-Python files) has no tokens and reads the raw
    line; the AST lane passes comment-only lines (tokenize), so a string that
    merely contains the directive text never waives (audit: S3/S4)."""
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines):
            if any(m.group(1).upper() == pattern_id for m in _ALLOW_RE.finditer(lines[idx])):
                return True
    return False


def _comment_lines(text: str) -> list[str]:
    """Per source line, the COMMENT tokens only (string content excluded)."""
    import tokenize  # noqa: PLC0415
    from io import StringIO  # noqa: PLC0415

    out = [""] * (text.count("\n") + 1)
    try:
        for tok in tokenize.generate_tokens(StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                for ln in range(tok.start[0], tok.end[0] + 1):
                    if 1 <= ln <= len(out):
                        out[ln - 1] += tok.string + " "
    except (tokenize.TokenError, IndentationError):
        return text.splitlines()
    return out


def count_suppressions(text: str) -> Counter[str]:
    """Count justified `# fl4write: allow-MPn` suppressions in text by pattern id."""
    counts: Counter[str] = Counter()
    for match in _ALLOW_RE.finditer(text):
        counts[match.group(1).upper()] += 1
    return counts


def _check_mp7(source: str, tree: ast.AST, lines: list[str], rel: str) -> list[StaticFinding]:
    if "limit" not in source and "page_size_param" not in source:
        return []
    out: list[StaticFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1 or not isinstance(node.ops[0], ast.Lt):
            continue
        if _is_suppressed(lines, node.lineno, "MP7"):
            continue
        if not (isinstance(node.left, ast.Call) and attr_chain(node.left.func) == "len"):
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
        if isinstance(node, ast.Call) and attr_chain(node.func) == "max" and len(node.args) == 2:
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


def scan_text(text: str, rel_path: str, *, code_checks: bool = True,
              guard_exceptions: tuple[str, ...] = (), guard_bases: tuple[str, ...] = ()) -> list[StaticFinding]:
    """Scan in-memory source text for MP1-MP9 (MP9 runs on all text files)."""
    lines = text.splitlines()
    findings = _check_mp9(lines, rel_path)
    if not code_checks or not rel_path.endswith(".py"):
        return findings
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return findings
    ctx = AstContext(
        tree=tree,
        lines=_comment_lines(text),
        rel=rel_path,
        sym_map=_symbol_map(tree),
        aliases=build_import_aliases(tree),
        is_suppressed=_is_suppressed,
        finding_cls=StaticFinding,
        guard_exceptions=tuple(guard_exceptions),
        guard_bases=tuple(guard_bases),
    )
    for checker in (check_mp1, check_mp2, check_mp3, check_mp4, check_mp5, check_mp6):
        findings.extend(checker(ctx))
    findings.extend(_check_mp7(text, tree, lines, rel_path))
    findings.extend(_check_mp8(tree, lines, rel_path, ctx.sym_map))
    return sorted(findings, key=lambda f: (f.pattern_id, f.path, f.line, f.message))


def scan_file(path: Path, rel_path: str | None = None, *, code_checks: bool = True,
              guard_exceptions: tuple[str, ...] = (), guard_bases: tuple[str, ...] = ()) -> list[StaticFinding]:
    """Read and scan one file for MP1-MP9 findings."""
    rel = rel_path if rel_path is not None else path.as_posix()
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if b"\0" in raw:
        return []
    return scan_text(raw.decode("utf-8", errors="ignore"), rel, code_checks=code_checks,
                     guard_exceptions=guard_exceptions, guard_bases=guard_bases)


def iter_repo_files(root: Path) -> list[tuple[Path, str]]:
    """List scannable non-symlink files inside root."""
    root_res = root.resolve()
    items: list[tuple[Path, str]] = []
    for path in sorted(root_res.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel_parts = path.relative_to(root_res).parts
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        rel = path.relative_to(root_res).as_posix()
        if is_scannable_rel_path(rel):
            items.append((path, rel))
    return items


def scan_repo(
    root: Path,
    *,
    include_tests_code: bool = False,
    patterns: set[str] | None = None,
    guard_exceptions: tuple[str, ...] = (),
    guard_bases: tuple[str, ...] = (),
) -> list[StaticFinding]:
    """Recursively scan a directory tree for MP1-MP9 findings."""
    findings: list[StaticFinding] = []
    for path, rel in iter_repo_files(root):
        in_tests = "tests" in Path(rel).parts
        run_code = path.suffix == ".py" and (include_tests_code or not in_tests)
        for item in scan_file(path, rel, code_checks=run_code, guard_exceptions=guard_exceptions, guard_bases=guard_bases):
            if patterns is None or item.pattern_id in patterns:
                findings.append(item)
    return sorted(findings, key=lambda f: (f.pattern_id, f.path, f.line, f.message))
