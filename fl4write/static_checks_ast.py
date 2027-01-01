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


def _is_reraise(node: ast.Raise, name: str | None) -> bool:
    """A re-raise propagates the caught exception AS ITSELF: a bare `raise`,
    or `raise exc` naming the handler's bound exception. `raise Other(...)`
    wraps (the guard is converted, not propagated); `raise X from exc` wraps."""
    if node.exc is None:
        return True
    return isinstance(node.exc, ast.Name) and name is not None and node.exc.id == name


def _always_raises(stmts: list[ast.stmt], name: str | None) -> bool:
    """Whether executing these statements always ends in a RE-RAISE of the
    caught exception — never a return, break, continue or fall-through, and
    never a wrapped exception. Bounded control-flow analysis over the AST
    (audit chunk 1's shapes d1/x1/c2/f1-f3 and the swallow-by-wrapping found
    in this repository are all decided by it):
      raise / raise exc            -> yes
      return, break, continue      -> no (completes)
      if/else: both branches yes   -> yes; otherwise falls through
      try: body yes AND every handler yes AND finally yes -> yes
      with: never evidence (a context manager may suppress)
      for: never (may run zero times); while True with no break/return
           and a body that always re-raises -> yes
      match: every case yes with a wildcard -> yes
    anything else (expression, nested def, ...) falls through to the next
    statement."""
    for st in stmts:
        if isinstance(st, ast.Raise):
            return _is_reraise(st, name)
        if isinstance(st, (ast.Return, ast.Break, ast.Continue)):
            return False
        if isinstance(st, ast.If):
            if st.orelse and _always_raises(st.body, name) and _always_raises(st.orelse, name):
                return True
        elif isinstance(st, ast.Try):
            if _always_raises(st.body, name) and all(_always_raises(h.body, h.name or name) for h in st.handlers) \
                    and (not st.finalbody or _always_raises(st.finalbody, name)):
                return True
        elif isinstance(st, ast.While) and isinstance(st.test, ast.Constant) and st.test.value is True:
            if _always_raises(st.body, name) and not any(isinstance(n, (ast.Break, ast.Return)) for n in ast.walk(st)):
                return True
        elif isinstance(st, ast.Match):
            cases = st.cases
            wildcard = any(isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None for c in cases)
            if wildcard and all(_always_raises(c.body, name) for c in cases):
                return True
    return False


def _re_raises(body: list[ast.stmt], name: str | None = None) -> bool:
    return _always_raises(body, name)


def _guard_names_in(node: ast.expr, guards: tuple[str, ...]) -> set[str]:
    """The configured guards an expression names: a name/attribute, or a tuple of them."""
    if isinstance(node, ast.Tuple):
        out: set[str] = set()
        for elt in node.elts:
            out |= _guard_names_in(elt, guards)
        return out
    if isinstance(node, (ast.Name, ast.Attribute)):
        last = node.id if isinstance(node, ast.Name) else node.attr
        return {g for g in guards if g.split(".")[-1] == last}
    return set()


def _propagated(body: list[ast.stmt], name: str | None, catchable: tuple[str, ...]) -> set[str]:
    """The configured guards this handler lets propagate AS THEMSELVES, among
    the guards it can CATCH: every catchable guard when the body always
    re-raises; plus the guards named by a top-level `if isinstance(exc, (G1,
    G2)): raise` whose body re-raises — the common deliberate-fallback shape
    (`except Exception as exc: if isinstance(exc, Guards): raise; ...degrade`).
    A conditional re-raise of anything else propagates no guard; a handler that
    catches only ValueError cannot propagate an OSError guard."""
    if _always_raises(body, name):
        return set(catchable)
    out: set[str] = set()
    for st in body:
        if isinstance(st, ast.If) and _always_raises(st.body, name) and isinstance(st.test, ast.Call) \
                and isinstance(st.test.func, ast.Name) and st.test.func.id == "isinstance" \
                and len(st.test.args) == 2 and isinstance(st.test.args[0], ast.Name) \
                and name is not None and st.test.args[0].id == name:
            out |= _guard_names_in(st.test.args[1], catchable)
    return out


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
        # EVERY configured guard must propagate as itself from every handler
        # that can catch it: unconditionally, or through an isinstance branch
        # that names it. Broad names are never guards.
        guards = tuple(g for g in ctx.guard_exceptions if g.split(".")[-1] not in _BROAD_EXC_NAMES)
        propagated: set[str] = set()
        for h in node.handlers:
            names = tuple(g for g in guards if _name_in_expr(h.type, (g,)))
            catchable = guards if _is_broad_handler(h, ctx.aliases) else names
            propagated |= _propagated(h.body, h.name, catchable)
        missing = tuple(g for g in guards if g not in propagated)
        for h in node.handlers:
            broad = _is_broad_handler(h, ctx.aliases)
            names = tuple(g for g in guards if _name_in_expr(h.type, (g,)))
            if (not broad and not names) or ctx.is_suppressed(ctx.lines, h.lineno, "MP1"):
                continue
            line_text = ctx.lines[h.lineno - 1] if 0 <= h.lineno - 1 < len(ctx.lines) else ""
            noqa = bool(_NOQA_BLE_RE.search(line_text))
            re_raises_all = _always_raises(h.body, h.name)
            if broad and _is_pass_only(h.body):
                out.append(ctx.finding_cls(
                    "MP1", "Major", ctx.rel, h.lineno,
                    "broad/bare except swallows error silently with pass",
                    ctx.sym_map.get(h.lineno, ""),
                ))
                continue
            here = _propagated(h.body, h.name, guards if broad else names)
            swallowed = tuple(g for g in names if g not in here)
            if swallowed and not noqa:
                out.append(ctx.finding_cls(
                    "MP1", "Major", ctx.rel, h.lineno,
                    "handler for " + "/".join(swallowed) + " swallows it (no re-raise as itself)",
                    ctx.sym_map.get(h.lineno, ""),
                ))
            if broad and not re_raises_all and not noqa:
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
