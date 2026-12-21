"""Direct nested calls read enclosing cells at invocation time."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from taut.analysis.python.scope_flow import BindingState, join_bindings
from taut.domain.facts import SymbolRef
from taut.domain.ids import SymbolId

type Function = ast.FunctionDef | ast.AsyncFunctionDef
type Environments = dict[SymbolId | None, dict[str, BindingState]]


def _body(function: Function) -> Iterator[ast.AST]:
    stack: list[ast.AST] = list(function.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _captured_names(
    child: Function, outer_names: set[str], local_names: set[str]
) -> frozenset[str]:
    """Generator bodies can execute later, outside the observed call context."""
    names: set[str] = set()
    for node in _body(child):
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return frozenset()
        if (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in outer_names
            and node.id not in local_names
        ):
            names.add(node.id)
    return frozenset(names)


@dataclass(frozen=True, slots=True)
class _Closure:
    parent: SymbolId
    symbol: SymbolId
    names: frozenset[str]
    escapes: bool


class ClosureFlow:
    def __init__(self) -> None:
        self._calls: dict[ast.Call, _Closure] = {}
        self._captures: dict[SymbolId, dict[str, BindingState]] = {}
        self._escaped: dict[SymbolId, SymbolId] = {}

    def plan(
        self,
        function: Function,
        parent: SymbolId,
        scopes: dict[ast.AST, SymbolId],
        locals_by_scope: dict[SymbolId, set[str]],
    ) -> None:
        nested = [
            item
            for item in function.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        if not nested:
            return
        # A coroutine object can be awaited much later. Only an immediate
        # await proves which outer bindings were present during execution.
        awaited: set[ast.expr] = set()
        calls: dict[str, list[ast.Call]] = {}
        definitions = Counter(item.name for item in nested)
        uses = Counter(
            node.id
            for node in ast.walk(function)
            if isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in definitions
        )
        for node in _body(function):
            if isinstance(node, ast.Await):
                awaited.add(node.value)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in definitions
                and not any(isinstance(arg, ast.NamedExpr) for arg in ast.walk(node))
            ):
                calls.setdefault(node.func.id, []).append(node)
        for child in nested:
            if child.decorator_list or definitions[child.name] != 1:
                continue
            direct = [
                call
                for call in calls.get(child.name, ())
                if isinstance(child, ast.FunctionDef) or call in awaited
            ]
            if not direct:
                continue
            symbol = scopes[child]
            names = _captured_names(child, locals_by_scope[parent], locals_by_scope[symbol])
            if names:
                closure = _Closure(parent, symbol, names, len(direct) != uses[child.name])
                for call in direct:
                    self._calls[call] = closure

    def capture(
        self, node: ast.Call, ref: SymbolRef, scope: SymbolId | None, bindings: Environments
    ) -> None:
        closure = self._calls.get(node)
        if not closure or scope != closure.parent or ref.symbol != closure.symbol:
            return
        observed = self._captures.setdefault(closure.symbol, {})
        for name in closure.names:
            value = bindings[scope].get(name)
            if name in observed:
                observed[name] = join_bindings((observed[name], value))
            else:
                observed[name] = value or BindingState(frozenset(), False)
        if closure.escapes:
            self._escaped[closure.symbol] = closure.parent

    def lookup(self, scope: SymbolId, name: str, bindings: Environments) -> BindingState | None:
        observed = self._captures.get(scope)
        if not observed or name not in observed:
            return None
        evidence = observed[name]
        if scope in self._escaped:
            return join_bindings((evidence, bindings[self._escaped[scope]].get(name)))
        return evidence
