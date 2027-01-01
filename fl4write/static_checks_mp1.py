"""MP1 — guard propagation, sound by construction (not by proving control flow).

A configured guard must leave the try statement as itself. The scanner does
not reason about arbitrary control flow: it ACCEPTS a handler only in forms
that are safe by construction, and reports every other handler that a guard
reaches as a Major. The caught exception's binding is trustworthy in every
accepted form because the raise is the body's only statement or its first
statement follows the isinstance test directly.

Accepted forms of a handler:
  1. ``raise``                                   — re-raises the active exception
  2. ``raise <name>`` where <name> is the handler's own ``as`` binding
  3. ``if isinstance(<binding>, <configured guards>): raise`` as the FIRST
     statement — the guards take the raise; what follows runs for other
     errors only (this repository's own fallback shape)

Dispatch: each guard goes to its FIRST matching handler in source order — a
broad handler (``Exception``/``BaseException``/bare), one naming the guard
through import aliases, or one naming a configured base class. A handler the
guard never reaches is not flagged; a later handler never repairs an earlier
loss.

Structural overrides, flagged wherever they appear: a ``finally`` that
returns, breaks, continues or raises a new exception discards the in-flight
one; ``contextlib.suppress(<guard, base or broad>)`` around the protected
body; an ``except*`` group handler a guard reaches is unproved unless it is
form 1 or 2. Waivers live in COMMENT tokens only (``# fl4write: allow-MP1:
<reason>``) — string content never waives.

Documented boundary — visible, never silent: a helper that re-raises, a base
class the project did not configure, a shadowed ``isinstance``, a loop or
branch around the raise. Each is reported as unproved and may be waived with
a reason; the waiver count is reported separately from proved propagation.
"""
from __future__ import annotations

import ast

BROAD = frozenset({"Exception", "BaseException"})
_EXITS = (ast.Return, ast.Break, ast.Continue)


def _leaf(node: ast.AST | None, aliases: dict[str, str]) -> str:
    from .static_checks_ast import resolved_chain  # noqa: PLC0415  (same package, no cycle at call time)

    return resolved_chain(node, aliases).split(".")[-1] if node is not None else ""


def _type_names(node: ast.AST | None, aliases: dict[str, str]) -> list[str]:
    if node is None:
        return ["*"]  # bare except matches everything
    if isinstance(node, ast.Tuple):
        return [_leaf(e, aliases) for e in node.elts]
    return [_leaf(node, aliases)]


def matched_guards(handler: ast.ExceptHandler, guards: tuple[str, ...], bases: tuple[str, ...],
                   aliases: dict[str, str]) -> tuple[str, ...]:
    """The guards a handler catches: by breadth, by name (aliases resolved), or
    through a configured base class."""
    names = _type_names(handler.type, aliases)
    if "*" in names or any(n in BROAD for n in names):
        return guards
    hit = tuple(g for g in guards if g in names)
    if any(b in names for b in bases):
        hit = guards  # a base class catches every guard beneath it
    return tuple(dict.fromkeys(hit))


def _isinstance_trusted(tree: ast.AST) -> bool:
    """The built-in, unless the module shadows it."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == "isinstance":
            return False
        if isinstance(node, (ast.ImportFrom, ast.Import)):
            for alias in node.names:
                if (alias.asname or alias.name) == "isinstance":
                    return False
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            holders: list[ast.AST] = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            for holder in holders:
                if any(isinstance(t, ast.Name) and t.id == "isinstance" for t in ast.walk(holder)):
                    return False
    return True


def _form(handler: ast.ExceptHandler, guards: tuple[str, ...], aliases: dict[str, str], trusted_isinstance: bool) -> str | None:
    body, name = handler.body, handler.name
    if len(body) == 1 and isinstance(body[0], ast.Raise):
        r = body[0]
        if r.exc is None:
            return "raise"
        if name and isinstance(r.exc, ast.Name) and r.exc.id == name:
            return "raise <caught>"
        return None  # a new exception object, a wrapped cause, a call: not identity
    if trusted_isinstance and name and body and isinstance(body[0], ast.If) and not body[0].orelse:
        test = body[0].test
        if (isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance"
                and len(test.args) == 2 and isinstance(test.args[0], ast.Name) and test.args[0].id == name):
            wanted = set(_type_names(test.args[1], aliases))
            inner = body[0].body
            if wanted and wanted <= set(guards) and len(inner) == 1 and isinstance(inner[0], ast.Raise) and inner[0].exc is None:
                return "isinstance fallback"
    return None


def _is_pass_only(body: list[ast.stmt]) -> bool:
    return all(isinstance(s, ast.Pass) for s in body) and bool(body)


def _suppressed_types(call: ast.Call, guards: tuple[str, ...], bases: tuple[str, ...], aliases: dict[str, str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(g for arg in call.args for g in matched_guards(
        _PseudoHandler(arg), guards, bases, aliases))) if call.args else guards


class _PseudoHandler(ast.ExceptHandler):
    def __init__(self, type_node: ast.expr) -> None:  # noqa: D107 — a shape adapter, not a parsed node
        super().__init__(type=type_node, name=None, body=[ast.Pass()])


def _law(ctx) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    guards = tuple(g for g in ctx.guard_exceptions if g.split(".")[-1] not in BROAD)
    bases = tuple(b for b in (getattr(ctx, "guard_bases", ()) or ()) if b.split(".")[-1] not in BROAD)
    return guards, bases, _isinstance_trusted(ctx.tree)


def _is_broad(handler: ast.ExceptHandler, aliases: dict[str, str]) -> bool:
    return bool(matched_guards(handler, (), (), aliases)) or handler.type is None or any(
        n in BROAD or n == "*" for n in _type_names(handler.type, aliases))


def _suppress_findings(ctx, guards: tuple[str, ...], bases: tuple[str, ...]) -> list:
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.With) or not node.items:
            continue
        for item in node.items:
            call = item.context_expr
            if isinstance(call, ast.Call) and _leaf(call.func, ctx.aliases) == "suppress":
                lost = _suppressed_types(call, guards, bases, ctx.aliases)
                if lost and not ctx.is_suppressed(ctx.lines, node.lineno, "MP1"):
                    out.append(ctx.finding_cls(
                        "MP1", "Major", ctx.rel, node.lineno,
                        "contextlib.suppress discards " + "/".join(lost) + " before any handler runs",
                        ctx.sym_map.get(node.lineno, "")))
    return out


def _finally_findings(ctx, node) -> list:
    """A finally that returns, breaks, continues or raises a new exception
    discards the in-flight one."""
    for stmt in node.finalbody:
        for sub in ast.walk(stmt):
            if isinstance(sub, _EXITS) or (isinstance(sub, ast.Raise) and sub.exc is not None):
                line = getattr(sub, "lineno", node.lineno)
                if not ctx.is_suppressed(ctx.lines, line, "MP1"):
                    return [ctx.finding_cls(
                        "MP1", "Major", ctx.rel, line,
                        "finally discards an in-flight exception (return/break/continue or a new raise)",
                        ctx.sym_map.get(line, ""))]
                return []
    return []


def _first_match(node, guards: tuple[str, ...], bases: tuple[str, ...], aliases: dict[str, str]) -> dict[int, list[str]]:
    """Each guard goes to its FIRST matching handler in source order."""
    reached: dict[int, list[str]] = {}
    for g in guards:
        for h in node.handlers:
            if g in matched_guards(h, guards, bases, aliases):
                reached.setdefault(id(h), []).append(g)
                break
    return reached


def _handler_form(node, handler, guards: tuple[str, ...], aliases: dict[str, str], trusted: bool) -> str | None:
    """The accepted form of a handler, or None when it is not one of them. An
    except* handler is only ever the bare raise."""
    is_star = isinstance(node, ast.TryStar)
    if is_star:
        only = handler.body
        return "raise" if len(only) == 1 and isinstance(only[0], ast.Raise) and only[0].exc is None else None
    return _form(handler, guards, aliases, trusted)


def _handler_findings(ctx, node, guards: tuple[str, ...], bases: tuple[str, ...], trusted: bool) -> list:
    reached = _first_match(node, guards, bases, ctx.aliases)
    out: list = []
    for h in node.handlers:
        lost = tuple(reached.get(id(h), []))
        broad = _is_broad(h, ctx.aliases)
        if (not lost and not broad) or ctx.is_suppressed(ctx.lines, h.lineno, "MP1"):
            continue
        if broad and _is_pass_only(h.body):
            # the one universal Major: a broad handler that does nothing at all
            out.append(ctx.finding_cls("MP1", "Major", ctx.rel, h.lineno,
                                       "broad/bare except swallows error silently with pass", ctx.sym_map.get(h.lineno, "")))
            continue
        if not lost and guards:
            continue  # a broad handler the guards never reach, under a law: a deliberate fallback
        form = _handler_form(node, h, guards, ctx.aliases, trusted)
        if lost and form is None:
            message = ("broad/bare except omits " if broad else "handler for ") + "/".join(lost)
            message += " re-raise" if broad else " swallows it (no unconditional re-raise)"
            out.append(ctx.finding_cls("MP1", "Major", ctx.rel, h.lineno, message, ctx.sym_map.get(h.lineno, "")))
        elif not lost and broad and not guards and form is None:
            out.append(ctx.finding_cls("MP1", "Minor", ctx.rel, h.lineno,
                                       "broad/bare except logs or continues without re-raising (silent-failure risk)",
                                       ctx.sym_map.get(h.lineno, "")))
    return out


def check(ctx) -> list:
    guards, bases, trusted = _law(ctx)
    out = _suppress_findings(ctx, guards, bases)
    for node in ast.walk(ctx.tree):
        if isinstance(node, (ast.Try, ast.TryStar)):
            out += _finally_findings(ctx, node)
            out += _handler_findings(ctx, node, guards, bases, trusted)
    return out
