"""MP1 — guard propagation, sound by construction (not by proving control flow).

A configured guard must leave the try statement as itself. The scanner does
not reason about arbitrary control flow: it ACCEPTS a handler only in forms
that are safe by construction, and reports every other handler that a guard
reaches as a Major. A handler the guard never reaches is not flagged; a later
handler never repairs an earlier loss (first-match dispatch in source order).

Resolution is conservative: a handler's type names are matched against the
law only when they resolve — an import alias (per scope: a function's own
imports override the module's, another function's never leak), a
module-level class, a builtin — and are not shadowed by a local binding in
the enclosing function. An attribute chain is trusted only through an
imported module or alias: ``X.OutOfBoundsWrite`` on a local class proves
nothing. A name that cannot be resolved is UNKNOWN and treated as catching
every guard: unproved until it takes an accepted form or carries a reasoned
waiver — and a guard that may have passed an unknown handler is still
checked against every later handler (an uncertain match never ends dispatch).

Accepted forms of a handler:
  1. ``raise``                                   — re-raises the active exception
  2. ``raise <binding>`` / ``raise <binding> from <safe cause>`` where
     <binding> is the handler's own ``as`` binding and ``<safe cause>`` is
     ``None``, an unshadowed builtin exception class, or a single-arg call of
     a simple builtin exception class with a primitive constant argument —
     anything else (kwargs, multi-arg constructors, arbitrary calls, rebound
     names) can raise or replace the guard and is not accepted
  3. ``if isinstance(<binding>, <every guard that reaches this handler, or a
     configured base>): raise`` as the FIRST statement, with the built-in
     ``isinstance`` unshadowed in the enclosing scope — the guards take the
     raise; what follows runs for other errors only. A subset of the reached
     guards is NOT enough; with no law configured the test proves nothing.
Never accepted: ``except*`` — a bare raise inside a group handler wraps the
guard in an ExceptionGroup, so the guard never leaves as itself.

Structural overrides, flagged wherever they appear: a ``finally`` that
returns, breaks, continues or raises a new exception discards the in-flight
one — and so does a cleanup that RAISES, so any call — or division, subscript,
await, assert — inside a ``finally`` is unproved (waivable with a reason);
calls inside a real ``with contextlib.suppress(OSError | <broad>):`` block are
contained (implicit operations like ``1 / 0`` or ``assert`` are not);
``contextlib.suppress(<guard, base, broad, unknown or *args>)`` around the
protected body, through an alias or a pre-built context manager bound in the
scope or at module level; an empty ``suppress()`` catches nothing.
Waivers live in COMMENT tokens only (``# fl4write: allow-MP1: <reason>``,
the reason must contain a letter) — string content never waives.

Documented boundary — visible, never silent: a helper that re-raises, a
saved alias raised later, a cleanup-then-raise, a loop or branch around the
raise, a call inside a nested try in a finally (its handlers may not catch
what it raises), a non-trivial explicit cause (arbitrary calls, keyword args,
multi-arg exception constructors, or rebound names). Each is reported as
unproved and may be waived with a reason; the waiver count is reported
separately from proved propagation.
"""
from __future__ import annotations

import ast
import builtins

BROAD = frozenset({"Exception", "BaseException", "ExceptionGroup", "BaseExceptionGroup"})

_EXITS = (ast.Return, ast.Break, ast.Continue)
_BUILTINS = frozenset(dir(builtins))
_SAFE_CAUSE_BUILTINS = frozenset({
    "Exception", "RuntimeError", "ValueError", "TypeError", "KeyError",
    "LookupError", "IndexError", "AttributeError", "OSError", "AssertionError",
    "NotImplementedError", "EOFError", "StopIteration", "ZeroDivisionError",
    "ArithmeticError", "NameError", "ImportError", "ModuleNotFoundError",
    "MemoryError", "BufferError", "ReferenceError", "SystemError",
})
_RAISING_OPS = (ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
# calls a finally may make without being suspected of replacing the in-flight
# exception: lock/slot release, handle close, logging. Anything else is reported.
_SAFE_CLEANUP = frozenset({"release", "acquire", "close", "aclose", "join", "wait", "notify", "notify_all", "flush",
                           "debug", "info", "warning", "warn", "error", "exception", "log", "critical", "print", "discard",
                           "shutdown", "server_close", "current_thread", "fileno",
                           "exists", "is_dir", "is_file", "clear", "now", "utcnow", "monotonic", "time", "perf_counter",
                           "items", "keys", "values", "get", "copy", "name", "pid", "startswith", "endswith", "lower", "upper",
                           "suppress", "update", "setdefault", "removeHandler", "addHandler", "setLevel",
                           "append", "round", "isoformat", "extend"})
# calls safe by construction: the standard library promises these do not raise
_SAFE_KWARGS = {"rmtree": ("ignore_errors",), "unlink": ("missing_ok",)}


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


def _defaulted_params(args: ast.arguments) -> set[str]:
    """Parameters that carry a default: an explicit rebinding to something else."""
    positional = list(args.posonlyargs) + list(args.args)
    names = {a.arg for a, _ in zip(positional[len(positional) - len(args.defaults):], args.defaults, strict=True)}
    return names | {a.arg for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True) if d is not None}


def _local_bindings(func: ast.AST | None, include_imports: bool = True, plain_params: bool = True) -> set[str]:
    """Names bound in the function's own scope: parameters, assignments, loop
    targets, with/except bindings, imports. Nested functions do not shadow.
    A function-local import binds a real class (``from .x import Y``): it is a
    binding for predicate-shadowing purposes, but it is not an UNKNOWN class —
    resolve() excludes it from the shadow test. A parameter WITHOUT a default
    is the caller handing in the class the name announces (a corpus-clean
    injection shape); with ``plain_params=False`` only defaulted parameters
    count — a default is a visible rebinding to something else (N08, N53)."""
    if func is None:
        return set()
    args = getattr(func, "args", None)
    bound = (_argument_names(args) if plain_params else _defaulted_params(args)) if isinstance(args, ast.arguments) else set()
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


def _own_statements(body: list[ast.stmt]) -> list[ast.AST]:
    """Every node of one scope's own statements in source order, never entering
    a nested def, class or lambda."""
    out: list[ast.AST] = []
    stack: list[ast.AST] = list(reversed(body))
    while stack:
        node = stack.pop()
        out.append(node)
        if not isinstance(node, _FUNC + (ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(node))))
    return out


def _module_bindings(tree: ast.AST) -> set[str]:
    """Names bound at module level (defs, classes, imports, assignments)."""
    bound: set[str] = set()
    for node in _own_statements(list(getattr(tree, "body", []))):
        if isinstance(node, _FUNC + (ast.ClassDef,)):
            bound.add(node.name)
        else:
            bound |= _binding_of(node, include_imports=True)
    return bound


def _scope_imports(body: list[ast.stmt]) -> tuple[dict[str, str], set[str]]:
    """(import aliases, imported names) bound by one scope's own statements —
    relative imports included, so `from . import writeguard` makes `writeguard`
    a trusted module holder in that scope."""
    from .static_checks_ast import build_import_aliases  # noqa: PLC0415

    aliases: dict[str, str] = {}
    names: set[str] = set()
    for node in _own_statements(body):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            aliases.update(build_import_aliases(ast.Module(body=[node], type_ignores=[])))
            names |= {(a.asname or a.name.split(".")[0]) if isinstance(node, ast.Import) else (a.asname or a.name)
                      for a in node.names if a.name != "*"}
    return aliases, names


def _assigned_value(body: list[ast.stmt], name: str) -> ast.expr | None:
    """The value bound to `name` by one scope's own plain assignments (the last one wins)."""
    found = None
    for node in _own_statements(body):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.expr) and any(
                isinstance(t, ast.Name) and t.id == name for t in node.targets):
            found = node.value
    return found


class _Resolver:
    """Conservative name resolution for one module: what a handler or a
    suppress() argument can be shown to catch."""

    def __init__(self, tree: ast.AST, aliases: dict[str, str], guards: tuple[str, ...], bases: tuple[str, ...]) -> None:
        self.tree, self.aliases, self.guards, self.bases = tree, aliases, guards, bases
        self.classes = {n.name for n in getattr(tree, "body", []) if isinstance(n, ast.ClassDef)}
        self.module_bound = _module_bindings(tree)
        self.isinstance_trusted_module = not _shadowed_scopes(tree, ("isinstance",))
        # import aliases per scope: the module's own statements, overridden by a
        # function's own imports — a local import in another function never leaks
        self.module_aliases, self.module_imported = _scope_imports(list(getattr(tree, "body", [])))
        self._scoped: dict[int, tuple[dict[str, str], set[str]]] = {}
        self._local_classes: dict[int, set[str]] = {}

    def _classes_in(self, scope: ast.AST | None) -> set[str]:
        if scope is None or not hasattr(scope, "body"):
            return set()
        if id(scope) not in self._local_classes:
            self._local_classes[id(scope)] = {
                n.name for n in _own_statements(scope.body) if isinstance(n, ast.ClassDef)
            }
        return self._local_classes[id(scope)]

    def _imports_in(self, scope: ast.AST | None) -> tuple[dict[str, str], set[str]]:
        if scope is None or not hasattr(scope, "body"):
            return self.module_aliases, self.module_imported
        if id(scope) not in self._scoped:
            aliases, names = _scope_imports(scope.body)
            self._scoped[id(scope)] = ({**self.module_aliases, **aliases}, self.module_imported | names)
        return self._scoped[id(scope)]

    def aliases_in(self, scope: ast.AST | None) -> dict[str, str]:
        """Import aliases as seen from one scope."""
        return self._imports_in(scope)[0]

    def imported_in(self, scope: ast.AST | None) -> set[str]:
        """Names imported by the module or by this very scope: trusted holders."""
        return self._imports_in(scope)[1]

    def leaf(self, node: ast.expr | None, scope: ast.AST | None) -> str:
        from .static_checks_ast import attr_chain, resolved_chain  # noqa: PLC0415

        return resolved_chain(node, self.aliases_in(scope)).split(".")[-1] if node is not None and attr_chain(node) else ""

    def resolve(self, node: ast.expr, scope: ast.AST | None) -> tuple[tuple[str, ...], bool]:
        """(guards caught, unknown): unknown when the name cannot be shown to be
        a non-guard class — then it is treated as catching every guard. An
        attribute chain is trusted only through an imported module or alias:
        `X.OutOfBoundsWrite` on a local class proves nothing."""
        from .static_checks_ast import attr_chain  # noqa: PLC0415

        chain = attr_chain(node)
        leaf, head = self.leaf(node, scope), chain.partition(".")[0]
        if not leaf:
            return self.guards, True
        if head and head in _local_bindings(scope, include_imports=False, plain_params=False):
            return (), True  # an assignment/loop/with rebinding or a defaulted parameter shadows the name: unknown class
        args = getattr(scope, "args", None) if scope is not None else None
        if head and isinstance(args, ast.arguments) and head in _argument_names(args) and head in _BUILTINS:
            return (), True  # a plain parameter shadowing a builtin exception proves nothing about what it catches
        if "." in chain and head not in self.imported_in(scope):
            return (), True  # X.Name: the holder is not an imported module/alias, so the leaf proves nothing
        if leaf in BROAD or leaf == "*":
            return self.guards, False
        if leaf in self.guards:
            return (leaf,), False
        if leaf in self.bases:
            return self.guards, False
        imported = self.imported_in(scope)
        known = (leaf in _BUILTINS or leaf in self.classes or leaf in self._classes_in(scope)
                 or leaf in imported or head in self.aliases_in(scope) or head in imported)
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

    def _is_suppress(self, func: ast.AST, scope: ast.AST | None, seen: frozenset[str] = frozenset()) -> bool:
        if isinstance(func, ast.Attribute) and func.attr == "suppress":
            holder = func.value.id if isinstance(func.value, ast.Name) else ""
            return self.aliases_in(scope).get(holder, holder) in ("contextlib", "contextlib.suppress") or holder == "contextlib"
        if isinstance(func, ast.Name):
            if self.aliases_in(scope).get(func.id) == "contextlib.suppress":
                return True
            if func.id in seen:
                return False
            # an alias bound in this scope or at module level: sup = contextlib.suppress / cm = suppress(...)
            value = self._assigned(func.id, scope)
            next_seen = seen | {func.id}
            if value is not None:
                return self._is_suppress(value, scope, next_seen) or (
                    isinstance(value, ast.Call) and self._is_suppress(value.func, scope, next_seen)
                )
        return False

    def _assigned(self, name: str, scope: ast.AST | None) -> ast.expr | None:
        """The value bound to `name` by the scope's own assignments, else by the module's."""
        for body in ([scope.body] if scope is not None and hasattr(scope, "body") else []) + [list(getattr(self.tree, "body", []))]:
            value = _assigned_value(body, name)
            if value is not None:
                return value
        return None

    def stored_context(self, node: ast.AST, scope: ast.AST | None) -> ast.Call | None:
        """`with quiet:` where quiet was bound to a call: that call."""
        if isinstance(node, ast.Name):
            value = self._assigned(node.id, scope)
            return value if isinstance(value, ast.Call) else None
        return None


def _cause_ok(cause: ast.AST | None, resolver: _Resolver, scope: ast.AST | None) -> bool:
    """An explicit cause is accepted only when evaluating it cannot raise or
    replace the guard: None, an unshadowed builtin exception class, or a
    keyword-free single-primitive-arg call of a simple builtin exception class
    (N13). Anything else — kwargs, multi-arg constructors, arbitrary calls, or
    rebound/imported/parameterized names — is unproved (N11, N12)."""
    if cause is None or (isinstance(cause, ast.Constant) and cause.value is None):
        return True
    cls = cause.func if isinstance(cause, ast.Call) else cause
    if not (isinstance(cls, ast.Name) and cls.id in _BUILTINS):
        return False
    if cls.id in resolver.module_bound or cls.id in resolver.classes or cls.id in resolver.module_imported:
        return False
    if scope is not None and cls.id in _local_bindings(scope, include_imports=True, plain_params=True):
        return False
    target = getattr(builtins, cls.id, None)
    if not (isinstance(target, type) and issubclass(target, BaseException)):
        return False
    if isinstance(cause, ast.Call):
        return (
            cls.id in _SAFE_CAUSE_BUILTINS
            and not cause.keywords
            and len(cause.args) <= 1
            and all(isinstance(a, ast.Constant) and isinstance(a.value, (str, int, float, bool, bytes, type(None)))
                    for a in cause.args)
        )
    return True


def _raise_form(handler: ast.ExceptHandler, resolver: _Resolver, scope: ast.AST | None) -> str | None:
    """The body's only statement is a raise of the caught exception as itself."""
    body, name = handler.body, handler.name
    if not (len(body) == 1 and isinstance(body[0], ast.Raise)):
        return None
    r = body[0]
    if r.exc is None and r.cause is None:
        return "raise"
    if name and isinstance(r.exc, ast.Name) and r.exc.id == name and _cause_ok(r.cause, resolver, scope):
        return "raise <caught>"
    return None  # a new exception object, a computed cause, a call: not identity


def _isinstance_form(handler: ast.ExceptHandler, resolver: _Resolver, scope: ast.AST | None,
                     reached: tuple[str, ...]) -> str | None:
    """``if isinstance(exc, <every reached guard or a base>): raise`` as the first
    statement, with isinstance trusted in this scope, and nothing after the raise.
    The test must cover every guard dispatched to this handler; without a law
    there is nothing to prove and the form is not accepted."""
    body, name = handler.body, handler.name
    if not (name and body and isinstance(body[0], ast.If) and not body[0].orelse and resolver.isinstance_trusted(scope)):
        return None
    test = body[0].test
    if not (isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance"
            and len(test.args) == 2 and not test.keywords and isinstance(test.args[0], ast.Name) and test.args[0].id == name):
        return None
    wanted: set[str] = set()
    for type_node in _type_nodes(test.args[1]):
        caught, _ = resolver.resolve(type_node, scope)  # an unresolved name proves nothing: it is not in wanted
        wanted |= set(caught)
    covers = bool(resolver.guards) and (set(reached) <= wanted or any(
        resolver.leaf(t, scope) in resolver.bases for t in _type_nodes(test.args[1])))
    inner = body[0].body
    if covers and len(inner) == 1 and isinstance(inner[0], ast.Raise) and inner[0].exc is None and inner[0].cause is None:
        return "isinstance fallback"
    return None


def _form(handler: ast.ExceptHandler, resolver: _Resolver, scope: ast.AST | None, is_star: bool,
          reached: tuple[str, ...]) -> str | None:
    """The accepted form of a handler, or None when it is not one of them."""
    if is_star:
        return None  # a raise inside except* wraps the guard in an ExceptionGroup
    return _raise_form(handler, resolver, scope) or _isinstance_form(handler, resolver, scope, reached)


def _is_pass_only(body: list[ast.stmt]) -> bool:
    return all(isinstance(s, ast.Pass) for s in body) and bool(body)


def _raises_implicitly(node: ast.AST) -> bool:
    """An expression that raises by itself, without a call: division, modulo or
    power, a subscript read, an await, an assert."""
    if isinstance(node, ast.BinOp):
        return isinstance(node.op, _RAISING_OPS)
    if isinstance(node, ast.Subscript):
        return isinstance(node.ctx, ast.Load)  # a read can miss; a store is the restore idiom
    return isinstance(node, (ast.Await, ast.Assert))


def _suppressing_with(node: ast.AST, resolver: _Resolver, scope: ast.AST | None) -> bool:
    """A `with` whose context expression resolves to contextlib.suppress(...)
    covering OSError or a broad exception class — never empty suppress(), a
    fake method, or an unrelated exception like ValueError."""
    if not isinstance(node, (ast.With, ast.AsyncWith)):
        return False
    for item in node.items:
        ctx_expr = item.context_expr
        call = ctx_expr if isinstance(ctx_expr, ast.Call) else resolver.stored_context(ctx_expr, scope)
        if not isinstance(call, ast.Call) or not call.args or not resolver._is_suppress(call.func, scope):
            continue
        for arg in call.args:
            if isinstance(arg, ast.Starred):
                continue
            for type_node in _type_nodes(arg):
                _, unk = resolver.resolve(type_node, scope)
                if not unk and resolver.leaf(type_node, scope) in (BROAD | {"OSError"}):
                    return True
    return False


def _exit_reason(node: ast.AST, in_loop: bool, contained: bool) -> str | None:
    """Why this node can discard an in-flight exception while a finally runs, or None."""
    if isinstance(node, ast.Return):
        return "finally returns"
    if isinstance(node, (ast.Break, ast.Continue)):
        return None if in_loop else "finally breaks/continues"  # a loop in the finally holds its own break/continue
    if isinstance(node, ast.Raise) and node.exc is not None:
        return "finally raises a new exception"
    if isinstance(node, ast.Call) and not contained and not _safe_cleanup_call(node):
        return "a cleanup in finally can raise and replace the in-flight exception"
    if _raises_implicitly(node):
        return "an operation in finally can raise and replace the in-flight exception"
    return None


def _finally_exits(finalbody: list[ast.stmt], resolver: _Resolver, scope: ast.AST | None) -> list[tuple[int, str]]:
    """Everything in a finally that can discard an in-flight exception: an
    explicit return/break/continue (loop-local ones excepted), a new raise, or
    any call or implicitly raising operation — a cleanup that raises replaces
    the pending exception."""
    found: list[tuple[int, str]] = []

    def walk(node: ast.AST, in_loop: bool, contained: bool) -> None:
        contained = contained or _suppressing_with(node, resolver, scope)
        reason = _exit_reason(node, in_loop, contained)
        if reason is not None:
            found.append((getattr(node, "lineno", 0), reason))
        in_loop = in_loop or isinstance(node, (ast.For, ast.AsyncFor, ast.While))
        context_exprs = {id(i.context_expr) for i in node.items} if isinstance(node, (ast.With, ast.AsyncWith)) else set()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue  # another scope: its return/break does not exit this finally
            if id(child) in context_exprs:
                continue  # the containment expression itself (contextlib.suppress(...)) is not a cleanup
            held = contained or _suppressing_with(child, resolver, scope)
            walk(child, in_loop, held)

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
            context = item.context_expr
            scope = _enclosing_function(ctx.tree, node)
            call = context if isinstance(context, ast.Call) else resolver.stored_context(context, scope)
            if not isinstance(call, ast.Call):
                continue
            result = resolver.suppressed(call, scope)
            if result is None:
                continue
            lost, unknown = result
            lost = resolver.guards if unknown else lost
            if lost and not ctx.is_suppressed(ctx.lines, node.lineno, "MP1"):
                out.append(_finding(ctx, node.lineno, "Major",
                                    "contextlib.suppress discards " + "/".join(lost) + " before any handler runs"))
    return out


def _finally_findings(ctx, node, resolver: _Resolver) -> list:
    if ctx.is_suppressed(ctx.lines, node.lineno, "MP1"):
        return []
    scope = _enclosing_function(ctx.tree, node)
    exits = _finally_exits(node.finalbody, resolver, scope)
    exit_lines = {ln for ln, _ in exits}
    out: list = []
    seen_lines: set[int] = set()
    for line, why in exits:
        if line in seen_lines:
            continue
        seen_lines.add(line)
        if ctx.is_suppressed(ctx.lines[line - 1:line], 1, "MP1"):
            continue
        if (line - 1) not in exit_lines and ctx.is_suppressed(ctx.lines, line, "MP1"):
            continue
        out.append(_finding(ctx, line, "Major", f"{why}: the in-flight guard is discarded"))
    return out


def _matches(handler: ast.ExceptHandler, guard: str, resolver: _Resolver, scope: ast.AST | None) -> tuple[bool, bool]:
    """(can catch the guard, only because a type name is unresolved): bare, or a
    named class that is the guard, a base of the guards, everything — or unknown."""
    if handler.type is None:
        return True, False
    uncertain = False
    for type_node in _type_nodes(handler.type):
        caught, unknown = resolver.resolve(type_node, scope)
        if not unknown and guard in caught:
            return True, False
        uncertain |= unknown
    return uncertain, uncertain


def _is_broad(handler: ast.ExceptHandler, resolver: _Resolver, scope: ast.AST | None) -> tuple[bool, bool]:
    """(catches everything, names a class that cannot be resolved). Breadth is
    bare, Exception/BaseException, or a configured base of all the guards —
    independent of whether a law is configured; an unresolved name might be
    a guard under another name."""
    if handler.type is None:
        return True, False
    resolved = [resolver.resolve(t, scope) for t in _type_nodes(handler.type)]
    breadth = any(resolver.leaf(t, scope) in BROAD for t in _type_nodes(handler.type))
    return breadth, any(unknown for _, unknown in resolved)


def _first_match(node, resolver: _Resolver, scope: ast.AST | None) -> dict[int, tuple[str, ...]]:
    """Each guard goes to its FIRST matching handler in source order. A handler
    that matches only through an unresolved name may let the guard through, so
    the guard is also checked against every later handler."""
    reached: dict[int, list[str]] = {}
    for g in resolver.guards:
        for h in node.handlers:
            matched, uncertain = _matches(h, g, resolver, scope)
            if matched:
                reached.setdefault(id(h), []).append(g)
            if matched and not uncertain:
                break
    return {k: tuple(v) for k, v in reached.items()}


def _handler_form(node, handler, resolver: _Resolver, scope: ast.AST | None, reached: tuple[str, ...]) -> str | None:
    return _form(handler, resolver, scope, isinstance(node, ast.TryStar), reached)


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
        form = None if is_star and lost else _handler_form(node, h, resolver, scope, lost)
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
            out += _finally_findings(ctx, node, resolver)
            out += _handler_findings(ctx, node, resolver)
    return out
