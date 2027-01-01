"""MP1 — guard propagation, sound by construction (not by proving control flow).

A configured guard must leave the try statement as itself. The scanner does
not reason about arbitrary control flow: it ACCEPTS a handler only in forms
that are safe by construction, and reports every other handler that a guard
reaches as a Major. A handler the guard never reaches is not flagged; a later
handler never repairs an earlier loss (first-match dispatch in source order).

Resolution is conservative: a handler's type names are matched against the
law only when they resolve — an import alias, a module-level class, a
builtin — and are not shadowed by a local binding in the enclosing function.
A name that cannot be resolved is UNKNOWN and treated as catching every
guard: unproved until it takes an accepted form or carries a reasoned waiver.

Accepted forms of a handler:
  1. ``raise``                                   — re-raises the active exception
  2. ``raise <binding>`` / ``raise <binding> from None`` where <binding> is the
     handler's own ``as`` binding and nothing else — a computed cause can
     replace the guard and is not accepted
  3. ``if isinstance(<binding>, <every guard, or a configured base>): raise``
     as the FIRST statement, with the built-in ``isinstance`` unshadowed in
     the enclosing scope — the guards take the raise; what follows runs for
     other errors only. A subset of the guards is NOT enough.
Never accepted: ``except*`` — a bare raise inside a group handler wraps the
guard in an ExceptionGroup, so the guard never leaves as itself.

Structural overrides, flagged wherever they appear: a ``finally`` that
returns, breaks, continues or raises a new exception discards the in-flight
one — and so does a cleanup that RAISES, so any call inside a ``finally`` is
unproved (waivable with a reason); ``contextlib.suppress(<guard, base,
broad, unknown or *args>)`` around the protected body, through a local alias
or a pre-built context manager; an empty ``suppress()`` catches nothing.
Waivers live in COMMENT tokens only (``# fl4write: allow-MP1: <reason>``,
the reason must contain a letter) — string content never waives.

Documented boundary — visible, never silent: a helper that re-raises, a
saved alias raised later, a cleanup-then-raise, a loop or branch around the
raise. Each is reported as unproved and may be waived with a reason; the
waiver count is reported separately from proved propagation.
"""
from __future__ import annotations

import ast

BROAD = frozenset({"Exception", "BaseException"})
import builtins  # noqa: E402

_EXITS = (ast.Return, ast.Break, ast.Continue)
_BUILTINS = frozenset(dir(builtins))
# calls a finally may make without being suspected of replacing the in-flight
# exception: lock/slot release, handle close, logging. Anything else is reported.
_SAFE_CLEANUP = frozenset({"release", "acquire", "close", "aclose", "join", "wait", "notify", "notify_all", "flush",
                           "debug", "info", "warning", "warn", "error", "exception", "log", "critical", "print", "discard",
                           "cleanup", "shutdown", "server_close", "current_thread", "pop", "fileno",
                           "exists", "is_dir", "is_file", "clear", "now", "utcnow", "monotonic", "time", "perf_counter",
                           "items", "keys", "values", "get", "copy", "name", "pid", "startswith", "endswith", "lower", "upper",
                           "suppress", "update", "setdefault", "removeHandler", "addHandler", "setLevel",
                           "append", "round", "isoformat", "extend", "format"})
# calls safe by construction: the standard library promises these do not raise
_SAFE_KWARGS = {"rmtree": ("ignore_errors",), "unlink": ("missing_ok",), "rmdir": (), "kill": (), "terminate": ()}


def _safe_cleanup_call(call: ast.Call) -> bool:
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
    if name in _SAFE_CLEANUP:
        return True
    promised = _SAFE_KWARGS.get(name)
    if promised is not None:
        kwargs = {kw.arg: kw.value for kw in call.keywords}
        values = [kwargs[k] for k in promised if k in kwargs]
        return len(values) == len(promised) and all(isinstance(v, ast.Constant) and v.value is True for v in values)
    return False
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)


def _leaf(node: ast.AST | None, aliases: dict[str, str]) -> str:
    from .static_checks_ast import attr_chain, resolved_chain  # noqa: PLC0415

    return resolved_chain(node, aliases).split(".")[-1] if node is not None and attr_chain(node) else ""


def _head(node: ast.AST | None) -> str:
    from .static_checks_ast import attr_chain  # noqa: PLC0415

    chain = attr_chain(node)
    return chain.partition(".")[0] if chain else ""


def _type_nodes(node: ast.expr | None) -> list[ast.expr]:
    if node is None:
        return []
    if isinstance(node, ast.Tuple):
        elts: list[ast.expr] = []
        for e in node.elts:
            if isinstance(e, ast.expr):
                elts.append(e)
        return elts
    return [node]


def _enclosing_function(tree: ast.AST, node: ast.AST) -> ast.AST | None:
    best = None
    for candidate in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(candidate, _FUNC) and candidate.lineno <= line <= (candidate.end_lineno or candidate.lineno):
            if best is None or candidate.lineno >= best.lineno:
                best = candidate
    return best


def _argument_names(args: ast.arguments) -> set[str]:
    names = {a.arg for a in args.posonlyargs} | {a.arg for a in args.args} | {a.arg for a in args.kwonlyargs}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def _assignment_targets(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.Assign):
        return list(node.targets)
    return [h for h in (getattr(node, "target", None), getattr(node, "value", None)) if isinstance(h, ast.AST)]


def _binding_of(node: ast.AST, include_imports: bool) -> set[str]:
    """The names one statement binds in its own scope."""
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
        return {t.id for holder in _assignment_targets(node) for t in ast.walk(holder)
                if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store)}
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        return {t.id for t in ast.walk(node.target) if isinstance(t, ast.Name)}
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return {t.id for item in node.items if item.optional_vars is not None
                for t in ast.walk(item.optional_vars) if isinstance(t, ast.Name)}
    if isinstance(node, ast.ExceptHandler) and node.name:
        return {node.name}
    if isinstance(node, (ast.Import, ast.ImportFrom)) and include_imports:
        return {(a.asname or a.name).split(".")[0] for a in node.names}
    return set()


def _local_bindings(func: ast.AST | None, include_imports: bool = True) -> set[str]:
    """Names bound in the function's own scope: parameters, assignments, loop
    targets, with/except bindings, imports. Nested functions do not shadow.
    A function-local import binds a real class (``from .x import Y``): it is a
    binding for predicate-shadowing purposes, but it is not an UNKNOWN class —
    resolve() excludes it from the shadow test."""
    if func is None:
        return set()
    args = getattr(func, "args", None)
    bound = _argument_names(args) if isinstance(args, ast.arguments) else set()
    for node in ast.walk(func):
        if isinstance(node, _FUNC) and node is not func:
            continue
        bound |= _binding_of(node, include_imports)
    return bound


def _shadowed_scopes(tree: ast.AST, names: tuple[str, ...]) -> bool:
    """Whether a module-level import/assignment/def rebinds any of the names."""
    for node in ast.walk(tree):
        if isinstance(node, _FUNC) and node.name in names:
            return True
        if isinstance(node, (ast.ImportFrom, ast.Import)):
            for alias in node.names:
                if (alias.asname or alias.name) in names:
                    return True
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            holders = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            for holder in holders:
                if any(isinstance(t, ast.Name) and t.id in names for t in ast.walk(holder)):
                    return True
    return False


class _Resolver:
    """Conservative name resolution for one module: what a handler or a
    suppress() argument can be shown to catch."""

    def __init__(self, tree: ast.AST, aliases: dict[str, str], guards: tuple[str, ...], bases: tuple[str, ...]) -> None:
        self.tree, self.aliases, self.guards, self.bases = tree, aliases, guards, bases
        self.classes = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}
        # a name imported at module level is a real class from somewhere; a
        # guard imported under another name resolves through the import aliases
        self.imported = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
        self.imported |= {a.asname or a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.isinstance_trusted_module = not _shadowed_scopes(tree, ("isinstance",))

    def resolve(self, node: ast.expr, scope: ast.AST | None) -> tuple[tuple[str, ...], bool]:
        """(guards caught, unknown): unknown when the name cannot be shown to be
        a non-guard class — then it is treated as catching every guard."""
        leaf, head = _leaf(node, self.aliases), _head(node)
        if not leaf:
            return self.guards, True
        if head and head in _local_bindings(scope, include_imports=False):
            return (), True  # an assignment/loop/with rebinding shadows the module-level name: unknown class
        if leaf in BROAD or leaf == "*":
            return self.guards, False
        if leaf in self.guards:
            return (leaf,), False
        if leaf in self.bases:
            return self.guards, False
        known = (leaf in _BUILTINS or leaf in self.classes or leaf in self.imported or head in self.aliases
                 or head in self.imported)
        return ((), not known)

    def isinstance_trusted(self, scope: ast.AST | None) -> bool:
        return self.isinstance_trusted_module and "isinstance" not in _local_bindings(scope)

    def suppressed(self, call: ast.Call, scope: ast.AST | None) -> tuple[tuple[str, ...], bool] | None:
        """None when this is not a contextlib.suppress; else (guards discarded, unknown)."""
        if not self._is_suppress(call.func, scope):
            return None
        if not call.args:
            return (), False  # suppresses nothing
        hit: list[str] = []
        unknown = False
        for arg in call.args:
            if isinstance(arg, ast.Starred) or not isinstance(arg, (ast.Name, ast.Attribute, ast.Tuple, ast.Call)):
                return self.guards, True
            for type_node in _type_nodes(arg):
                caught, unk = self.resolve(type_node, scope)
                hit += list(caught)
                unknown |= unk
        return tuple(dict.fromkeys(hit)) or (self.guards if unknown else ()), unknown

    def _is_suppress(self, func: ast.AST, scope: ast.AST | None) -> bool:
        if isinstance(func, ast.Attribute) and func.attr == "suppress":
            return self.aliases.get(func.value.id if isinstance(func.value, ast.Name) else "", func.value.id if isinstance(func.value, ast.Name) else "") in ("contextlib", "contextlib.suppress") or (isinstance(func.value, ast.Name) and func.value.id == "contextlib")
        if isinstance(func, ast.Name):
            if self.aliases.get(func.id) in ("contextlib.suppress",):
                return True
            # a local alias: sup = contextlib.suppress / cm = suppress(...)
            if scope is not None:
                for node in ast.walk(scope):
                    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == func.id for t in node.targets):
                        return self._is_suppress(node.value, scope) or (isinstance(node.value, ast.Call) and self._is_suppress(node.value.func, scope))
        return False


def _raise_form(handler: ast.ExceptHandler) -> str | None:
    """The body's only statement is a raise of the caught exception as itself."""
    body, name = handler.body, handler.name
    if not (len(body) == 1 and isinstance(body[0], ast.Raise)):
        return None
    r = body[0]
    if r.exc is None and r.cause is None:
        return "raise"
    cause_ok = r.cause is None or (isinstance(r.cause, ast.Constant) and r.cause.value is None)
    if name and isinstance(r.exc, ast.Name) and r.exc.id == name and cause_ok:
        return "raise <caught>"
    return None  # a new exception object, a computed cause, a call: not identity


def _isinstance_form(handler: ast.ExceptHandler, resolver: _Resolver, scope: ast.AST | None) -> str | None:
    """``if isinstance(exc, <guards or bases>): raise`` as the first statement,
    with isinstance trusted in this scope, and nothing after the raise."""
    body, name = handler.body, handler.name
    if not (name and body and isinstance(body[0], ast.If) and not body[0].orelse and resolver.isinstance_trusted(scope)):
        return None
    test = body[0].test
    if not (isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance"
            and len(test.args) == 2 and isinstance(test.args[0], ast.Name) and test.args[0].id == name):
        return None
    wanted: set[str] = set()
    unknown = False
    for type_node in _type_nodes(test.args[1]):
        caught, unk = resolver.resolve(type_node, scope)
        wanted |= set(caught)
        unknown |= unk
    covers = unknown or wanted >= set(resolver.guards) or any(
        _leaf(t, resolver.aliases) in resolver.bases for t in _type_nodes(test.args[1]))
    inner = body[0].body
    if covers and len(inner) == 1 and isinstance(inner[0], ast.Raise) and inner[0].exc is None and inner[0].cause is None:
        return "isinstance fallback"
    return None


def _form(handler: ast.ExceptHandler, resolver: _Resolver, scope: ast.AST | None, is_star: bool) -> str | None:
    """The accepted form of a handler, or None when it is not one of them."""
    if is_star:
        return None  # a raise inside except* wraps the guard in an ExceptionGroup
    return _raise_form(handler) or _isinstance_form(handler, resolver, scope)


def _is_pass_only(body: list[ast.stmt]) -> bool:
    return all(isinstance(s, ast.Pass) for s in body) and bool(body)


def _finally_exits(finalbody: list[ast.stmt]) -> list[tuple[int, str]]:
    """Everything in a finally that can discard an in-flight exception: an
    explicit return/break/continue (loop-local ones excepted), a new raise, or
    any call — a cleanup that raises replaces the pending exception."""
    found: list[tuple[int, str]] = []

    def walk(node: ast.AST, in_loop: bool, contained: bool) -> None:
        items = node.items if isinstance(node, (ast.With, ast.AsyncWith)) else []
        context_exprs = {id(i.context_expr) for i in items}
        if context_exprs and any(isinstance(i.context_expr, ast.Call) and _leaf(i.context_expr.func, {}).split(".")[-1] == "suppress"
                                 for i in items):
            contained = True  # everything under a contextlib.suppress is contained by construction
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue  # another scope: its return/break does not exit this finally
            if id(child) in context_exprs:
                continue  # the containment expression itself (contextlib.suppress(...)) is not a cleanup
            loop = in_loop or isinstance(child, (ast.For, ast.AsyncFor, ast.While))
            held = contained or (isinstance(child, ast.Try) and bool(child.handlers))  # a call inside its own try is contained
            if isinstance(child, (ast.With, ast.AsyncWith)) and any(
                    isinstance(i.context_expr, ast.Call) and _leaf(i.context_expr.func, {}).split(".")[-1] == "suppress"
                    for i in child.items):
                held = True  # contextlib.suppress around the cleanup: contained by construction
            if isinstance(child, ast.Return):
                found.append((child.lineno, "finally returns"))
            elif isinstance(child, (ast.Break, ast.Continue)) and not loop:
                found.append((child.lineno, "finally breaks/continues"))
            elif isinstance(child, ast.Raise) and child.exc is not None:
                found.append((child.lineno, "finally raises a new exception"))
            elif isinstance(child, ast.Call) and not contained and not _safe_cleanup_call(child):
                found.append((child.lineno, "a cleanup in finally can raise and replace the in-flight exception"))
            walk(child, loop, held)

    for stmt in finalbody:
        walk(stmt, False, False)
    return found


def _law(ctx) -> tuple[tuple[str, ...], tuple[str, ...]]:
    guards = tuple(g for g in ctx.guard_exceptions if g.split(".")[-1] not in BROAD)
    bases = tuple(b for b in (getattr(ctx, "guard_bases", ()) or ()) if b.split(".")[-1] not in BROAD)
    return guards, bases


def _finding(ctx, line: int, severity: str, message: str):
    return ctx.finding_cls("MP1", severity, ctx.rel, line, message, ctx.sym_map.get(line, ""))


def _suppress_findings(ctx, resolver: _Resolver) -> list:
    out: list = []
    for node in ast.walk(ctx.tree):
        if not isinstance(node, (ast.With, ast.AsyncWith)) or not node.items:
            continue
        for item in node.items:
            call = item.context_expr
            if not isinstance(call, ast.Call):
                continue
            result = resolver.suppressed(call, _enclosing_function(ctx.tree, node))
            if result is None:
                continue
            lost, unknown = result
            lost = resolver.guards if unknown else lost
            if lost and not ctx.is_suppressed(ctx.lines, node.lineno, "MP1"):
                out.append(_finding(ctx, node.lineno, "Major",
                                    "contextlib.suppress discards " + "/".join(lost) + " before any handler runs"))
    return out


def _finally_findings(ctx, node) -> list:
    exits = _finally_exits(node.finalbody)
    if not exits:
        return []
    line, why = exits[0]
    if ctx.is_suppressed(ctx.lines, line, "MP1") or ctx.is_suppressed(ctx.lines, node.lineno, "MP1"):
        return []
    return [_finding(ctx, line, "Major", f"{why}: the in-flight guard is discarded")]


def _matches(handler: ast.ExceptHandler, guard: str, resolver: _Resolver, scope: ast.AST | None) -> bool:
    """Whether this handler can catch the guard: bare, or a named class that is
    the guard, a base of the guards, everything, or unknown."""
    if handler.type is None:
        return True
    for type_node in _type_nodes(handler.type):
        caught, unknown = resolver.resolve(type_node, scope)
        if unknown or guard in caught:
            return True
    return False


def _is_broad(handler: ast.ExceptHandler, resolver: _Resolver, scope: ast.AST | None) -> tuple[bool, bool]:
    """(catches everything, names a class that cannot be resolved). Breadth is
    bare, Exception/BaseException, or a configured base of all the guards —
    independent of whether a law is configured; an unresolved name might be
    a guard under another name."""
    if handler.type is None:
        return True, False
    resolved = [resolver.resolve(t, scope) for t in _type_nodes(handler.type)]
    breadth = any(_leaf(t, resolver.aliases).split(".")[-1] in BROAD for t in _type_nodes(handler.type))
    return breadth, any(unknown for _, unknown in resolved)


def _first_match(node, resolver: _Resolver, scope: ast.AST | None) -> dict[int, tuple[str, ...]]:
    """Each guard goes to its FIRST matching handler in source order."""
    reached: dict[int, list[str]] = {}
    for g in resolver.guards:
        for h in node.handlers:
            if _matches(h, g, resolver, scope):
                reached.setdefault(id(h), []).append(g)
                break
    return {k: tuple(v) for k, v in reached.items()}


def _handler_form(node, handler, resolver: _Resolver, scope: ast.AST | None) -> str | None:
    return _form(handler, resolver, scope, isinstance(node, ast.TryStar))


def _handler_findings(ctx, node, resolver: _Resolver) -> list:
    scope = _enclosing_function(ctx.tree, node)
    reached = _first_match(node, resolver, scope)
    out: list = []
    is_star = isinstance(node, ast.TryStar)
    for h in node.handlers:
        lost = reached.get(id(h), ())
        broad, unknown = _is_broad(h, resolver, scope)
        if (not lost and not broad and not unknown) or ctx.is_suppressed(ctx.lines, h.lineno, "MP1"):
            continue
        if broad and _is_pass_only(h.body):
            # the one universal Major: a broad handler that does nothing at all
            out.append(_finding(ctx, h.lineno, "Major", "broad/bare except swallows error silently with pass"))
            continue
        if not lost and not unknown and resolver.guards:
            continue  # every guard is re-raised by a naming handler: a deliberate fallback, no finding
        form = None if is_star and lost else _handler_form(node, h, resolver, scope)
        if (lost or unknown) and form is None:
            out.append(_finding(ctx, h.lineno, "Major", _lost_message(is_star, broad, unknown, lost, resolver.guards)))
        elif not lost and broad and not resolver.guards and form is None:
            out.append(_finding(ctx, h.lineno, "Minor", "broad/bare except logs or continues without re-raising (silent-failure risk)"))
    return out


def _lost_message(is_star: bool, broad: bool, unknown: bool, lost: tuple[str, ...], guards: tuple[str, ...]) -> str:
    if is_star:
        return "except* wraps " + "/".join(lost or guards) + " in an ExceptionGroup: the guard cannot leave as itself"
    if unknown and not lost:
        return "handler names an unresolved exception class and does not re-raise unconditionally (cannot prove it is not a guard)"
    if broad:
        return "broad/bare except omits " + "/".join(lost) + " re-raise"
    return "handler for " + "/".join(lost) + " swallows it (no unconditional re-raise)"


def check(ctx) -> list:
    guards, bases = _law(ctx)
    resolver = _Resolver(ctx.tree, ctx.aliases, guards, bases)
    out = _suppress_findings(ctx, resolver)
    for node in ast.walk(ctx.tree):
        if isinstance(node, (ast.Try, ast.TryStar)):
            out += _finally_findings(ctx, node)
            out += _handler_findings(ctx, node, resolver)
    return out
