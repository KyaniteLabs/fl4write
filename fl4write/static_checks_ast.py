"""AST checks for MP1-MP6 with import-alias resolution (split from static_checks.py)."""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass

_STATEFUL_NAME_RE = re.compile(r"(?:json|state|receipt|artifact|cert|ledger|pending)", re.IGNORECASE)
_BROAD_EXC_NAMES = frozenset({"Exception", "BaseException"})
_NOQA_BLE_RE = re.compile(r"#\s*noqa:\s*[^#\n]*BLE001\s*(?:—|--|-|:)\s*\S", re.IGNORECASE)
_XML_DANGEROUS = frozenset({
    "xml.etree.ElementTree.parse",
    "xml.etree.ElementTree.fromstring",
    "xml.etree.ElementTree.iterparse",
    "xml.etree.ElementTree.XMLPullParser",
    "ET.parse",
    "ET.fromstring",
    "ET.iterparse",
    "ET.XMLPullParser",
    "ElementTree.parse",
    "ElementTree.fromstring",
    "ElementTree.iterparse",
    "ElementTree.XMLPullParser",
})
_SUBPROCESS_CALLS = frozenset({
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
})
_SHELL_SINKS = frozenset({"os.system", "os.popen"})
_YAML_UNSAFE = frozenset({"yaml.unsafe_load", "yaml.full_load"})


@dataclass(frozen=True)
class AstContext:
    """Shared context passed to MP1-MP6 AST scanners."""

    tree: ast.AST
    lines: list[str]
    rel: str
    sym_map: dict[int, str]
    aliases: dict[str, str]
    is_suppressed: Callable[[list[str], int, str], bool]
    finding_cls: type
    # project-specific exceptions a broad handler must re-raise (a repo law, from
    # config). A universal reviewer has none: the finding is then advisory.
    guard_exceptions: tuple[str, ...] = ()


def attr_chain(node: ast.AST | None) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def build_import_aliases(tree: ast.AST) -> dict[str, str]:
    """Map imported local names to their fully qualified dotted module/symbol path."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                target = alias.name if alias.asname else alias.name.split(".", 1)[0]
                aliases[local] = target
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def resolved_chain(node: ast.AST | None, aliases: dict[str, str]) -> str:
    chain = attr_chain(node)
    if not chain:
        return ""
    head, sep, rest = chain.partition(".")
    mapped = aliases.get(head)
    if not mapped:
        return chain
    return f"{mapped}{sep}{rest}" if sep else mapped


def _name_in_expr(node: ast.AST | None, names: tuple[str, ...]) -> bool:
    return node is not None and any(
        (isinstance(sub, ast.Name) and sub.id in names)
        or (isinstance(sub, ast.Attribute) and sub.attr in names)
        for sub in ast.walk(node)
    )


def _is_broad_handler(handler: ast.ExceptHandler, aliases: dict[str, str]) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Tuple):
        return any(resolved_chain(elt, aliases).split(".")[-1] in _BROAD_EXC_NAMES for elt in handler.type.elts)
    return resolved_chain(handler.type, aliases).split(".")[-1] in _BROAD_EXC_NAMES


def _is_pass_only(body: list[ast.stmt]) -> bool:
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis


def _has_raise(body: list[ast.stmt]) -> bool:
    """Lexical: any nested raise. Kept for callers that only ask "is there a
    raise at all"; MP1 uses `_re_raises`, which asks whether it is reached."""
    return any(isinstance(sub, ast.Raise) for stmt in body for sub in ast.walk(stmt))


def _re_raises(body: list[ast.stmt]) -> bool:
    """Whether a handler body re-raises UNCONDITIONALLY: a raise at the top
    level of the body, or one in both branches of a top-level if/else. A raise
    under an if (the wrong class, conditionally), a try (annullable by a nested
    except), a with (suppressable), a loop (possibly dead) or a nested def
    (never called) is not evidence (audit chunk 1: d1, c2, f1-f3 — each let a
    failed write return True with MP1 silent)."""
    for stmt in body:
        if isinstance(stmt, ast.Raise):
            return True
        if isinstance(stmt, ast.If) and stmt.orelse and _re_raises(stmt.body) and _re_raises(stmt.orelse):
            return True
    return False


def _safe_yaml_loaders(tree: ast.AST) -> set[str]:
    loaders = {"SafeLoader", "CSafeLoader", "FullLoader"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            if any(attr_chain(base).endswith("SafeLoader") for base in node.bases):
                loaders.add(node.name)
    return loaders


def check_mp1(ctx: AstContext) -> list:
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Try):
            continue
        # EVERY configured guard must be re-raised, unconditionally, by a
        # handler that names it. Broad names are never guards: a repository
        # cannot exempt itself from the rule.
        guards = tuple(g for g in ctx.guard_exceptions if g.split(".")[-1] not in _BROAD_EXC_NAMES)
        re_raised = {g for h in node.handlers if _re_raises(h.body) for g in guards if _name_in_expr(h.type, (g,))}
        missing = tuple(g for g in guards if g not in re_raised)
        for h in node.handlers:
            broad = _is_broad_handler(h, ctx.aliases)
            names = tuple(g for g in guards if _name_in_expr(h.type, (g,)))
            if (not broad and not names) or ctx.is_suppressed(ctx.lines, h.lineno, "MP1"):
                continue
            line_text = ctx.lines[h.lineno - 1] if 0 <= h.lineno - 1 < len(ctx.lines) else ""
            re_raises = _re_raises(h.body)
            if broad and _is_pass_only(h.body):
                out.append(ctx.finding_cls(
                    "MP1", "Major", ctx.rel, h.lineno,
                    "broad/bare except swallows error silently with pass",
                    ctx.sym_map.get(h.lineno, ""),
                ))
                continue
            if names and not re_raises:
                # a handler that names a configured guard and does not re-raise
                # it swallows exactly what the law says must propagate
                out.append(ctx.finding_cls(
                    "MP1", "Major", ctx.rel, h.lineno,
                    "handler for " + "/".join(names) + " swallows it (no unconditional re-raise)",
                    ctx.sym_map.get(h.lineno, ""),
                ))
            if broad and not re_raises and not _NOQA_BLE_RE.search(line_text):
                if missing:
                    out.append(ctx.finding_cls(
                        "MP1", "Major", ctx.rel, h.lineno,
                        "broad/bare except omits " + "/".join(missing) + " re-raise",
                        ctx.sym_map.get(h.lineno, ""),
                    ))
                elif not guards:
                    out.append(ctx.finding_cls(
                        "MP1", "Minor", ctx.rel, h.lineno,
                        "broad/bare except logs or continues without re-raising (silent-failure risk)",
                        ctx.sym_map.get(h.lineno, ""),
                    ))
    return out


def _has_empty_proxy_handler(call: ast.Call, aliases: dict[str, str]) -> bool:
    for arg in call.args:
        if isinstance(arg, ast.Call) and resolved_chain(arg.func, aliases).endswith("ProxyHandler"):
            if arg.args and isinstance(arg.args[0], ast.Dict) and not arg.args[0].keys:
                return True
    return False


def _has_no_redirect(call: ast.Call, aliases: dict[str, str]) -> bool:
    for arg in call.args:
        if not isinstance(arg, ast.Call):
            continue
        callee = resolved_chain(arg.func, aliases).split(".")[-1]
        if callee.startswith(("NoRedirect", "_NoRedirect")):
            return True
    return False


def check_mp2(ctx: AstContext) -> list:
    if ctx.rel.endswith("http_client.py"):
        return []
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call) or ctx.is_suppressed(ctx.lines, node.lineno, "MP2"):
            continue
        chain = resolved_chain(node.func, ctx.aliases)
        if chain in ("urllib.request.urlopen", "request.urlopen"):
            out.append(ctx.finding_cls(
                "MP2", "Critical", ctx.rel, node.lineno,
                "raw urllib.request.urlopen bypasses http_client no-redirect/proxy hardening",
                ctx.sym_map.get(node.lineno, ""),
            ))
        elif chain in ("urllib.request.build_opener", "request.build_opener"):
            if not (_has_empty_proxy_handler(node, ctx.aliases) and _has_no_redirect(node, ctx.aliases)):
                out.append(ctx.finding_cls(
                    "MP2", "Critical", ctx.rel, node.lineno,
                    "build_opener missing ProxyHandler({}) and NoRedirect handler",
                    ctx.sym_map.get(node.lineno, ""),
                ))
    return out


def check_mp3(ctx: AstContext) -> list:
    if ctx.rel.endswith("junit_parse.py"):
        return []
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call) or ctx.is_suppressed(ctx.lines, node.lineno, "MP3"):
            continue
        chain = resolved_chain(node.func, ctx.aliases)
        if chain in _XML_DANGEROUS:
            out.append(ctx.finding_cls(
                "MP3", "Critical", ctx.rel, node.lineno,
                f"direct XML parse {chain} bypasses junit_parse safe XML validation",
                ctx.sym_map.get(node.lineno, ""),
            ))
    return out


def _git_missing_separator(call: ast.Call) -> bool:
    if not call.args or not isinstance(call.args[0], (ast.List, ast.Tuple)):
        return False
    elts = [e.value for e in call.args[0].elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    if len(elts) >= 2 and elts[0] == "git" and elts[1] in ("fetch", "push"):
        return "--" not in elts
    return False


def _has_truthy_shell_kw(call: ast.Call) -> bool:
    return any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and bool(kw.value.value)
        for kw in call.keywords
    )


def check_mp4(ctx: AstContext) -> list:
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call) or ctx.is_suppressed(ctx.lines, node.lineno, "MP4"):
            continue
        chain = resolved_chain(node.func, ctx.aliases)
        if chain in _SHELL_SINKS:
            out.append(ctx.finding_cls(
                "MP4", "Critical", ctx.rel, node.lineno,
                f"{chain} invokes a shell and risks command injection",
                ctx.sym_map.get(node.lineno, ""),
            ))
        elif chain in _SUBPROCESS_CALLS and _has_truthy_shell_kw(node):
            out.append(ctx.finding_cls(
                "MP4", "Critical", ctx.rel, node.lineno,
                "subprocess call with truthy shell= risks command injection",
                ctx.sym_map.get(node.lineno, ""),
            ))
        elif _git_missing_separator(node):
            out.append(ctx.finding_cls(
                "MP4", "Critical", ctx.rel, node.lineno,
                "git fetch/push argv omits '--' option separator before remote/ref arguments",
                ctx.sym_map.get(node.lineno, ""),
            ))
    return out


def check_mp5(ctx: AstContext) -> list:
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call) or ctx.is_suppressed(ctx.lines, node.lineno, "MP5"):
            continue
        chain = resolved_chain(node.func, ctx.aliases)
        if chain in ("tempfile.mktemp", "mktemp"):
            out.append(ctx.finding_cls(
                "MP5", "Major", ctx.rel, node.lineno,
                "tempfile.mktemp is race-prone; use mkstemp or NamedTemporaryFile",
                ctx.sym_map.get(node.lineno, ""),
            ))
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("write_text", "write_bytes"):
            target_text = ast.unparse(node.func.value)
            if _STATEFUL_NAME_RE.search(target_text):
                out.append(ctx.finding_cls(
                    "MP5", "Major", ctx.rel, node.lineno,
                    f"non-atomic {node.func.attr} on stateful artifact target ({target_text[:40]})",
                    ctx.sym_map.get(node.lineno, ""),
                ))
    return out


def check_mp6(ctx: AstContext) -> list:
    safe_loaders = _safe_yaml_loaders(ctx.tree)
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call) or ctx.is_suppressed(ctx.lines, node.lineno, "MP6"):
            continue
        chain = resolved_chain(node.func, ctx.aliases)
        if chain in _YAML_UNSAFE:
            out.append(ctx.finding_cls(
                "MP6", "Critical", ctx.rel, node.lineno,
                f"{chain} allows unsafe YAML deserialization",
                ctx.sym_map.get(node.lineno, ""),
            ))
        elif chain == "yaml.load":
            loader_kw = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
            loader_name = attr_chain(loader_kw).split(".")[-1] if loader_kw is not None else ""
            if loader_name not in safe_loaders:
                out.append(ctx.finding_cls(
                    "MP6", "Critical", ctx.rel, node.lineno,
                    "yaml.load without SafeLoader subclass allows unsafe deserialization",
                    ctx.sym_map.get(node.lineno, ""),
                ))
        elif chain in ("eval", "exec"):
            out.append(ctx.finding_cls(
                "MP6", "Critical", ctx.rel, node.lineno,
                f"dynamic code execution via {chain}() is prohibited in runtime code",
                ctx.sym_map.get(node.lineno, ""),
            ))
    return out
