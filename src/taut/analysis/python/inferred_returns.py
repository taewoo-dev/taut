"""Record simple return paths at their execution site for later project linking."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace

from taut.analysis.contracts import ReceiverPath
from taut.analysis.python.receiver_flow import Function, FunctionKey, ReceiverFlow, is_generator
from taut.analysis.python.scope_flow import BindingState
from taut.domain.facts import SymbolRef
from taut.domain.ids import SymbolId

_DYNAMIC_CLASS = frozenset(
    {"__new__", "__getattr__", "__getattribute__", "__setattr__", "__delattr__", "__dict__"}
)
_BROAD_TYPES = frozenset({"typing.Any", "typing_extensions.Any", "builtins.object"})
_LINEAR = (ast.Assign, ast.AnnAssign, ast.Import, ast.ImportFrom, ast.Expr, ast.Pass)


def _plain_class(node: ast.ClassDef, refs: dict[ast.AST, SymbolRef]) -> bool:
    if node.bases or node.keywords or node.type_params:
        return False
    if not node.decorator_list:
        return True
    if len(node.decorator_list) != 1:
        return False
    decorator = node.decorator_list[0]
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    ref = refs.get(target)
    return ref is not None and ref.symbol == SymbolId("dataclasses.dataclass")


def _final_return(node: Function) -> ast.Return | None:
    """Only one reachable exit. In particular, never pick a branch by traversal order."""
    if node.returns or node.decorator_list or node.type_params or not node.body:
        return None
    last = node.body[-1]
    if not isinstance(last, ast.Return) or last.value is None:
        return None
    if not all(isinstance(stmt, _LINEAR) for stmt in node.body[:-1]) or is_generator(node):
        return None
    return last


@dataclass(frozen=True, slots=True)
class _Declaration:
    owner: SymbolId | None
    name: str
    state: BindingState


class ReturnInference:
    """Keep inferred evidence separate from the declared function contracts."""

    def __init__(
        self,
        states: dict[SymbolId | None, dict[str, BindingState]],
        values: ReceiverFlow,
    ) -> None:
        self._states = states
        self._values = values
        self._seen: set[SymbolId] = set()
        self._stable: dict[SymbolId, _Declaration] = {}
        self._classes: list[SymbolId] = []
        self._scopes: set[SymbolId] = set()
        self._plans: dict[ast.Return, FunctionKey] = {}
        self._results: dict[FunctionKey, ReceiverPath] = {}

    def _record(self, owner: SymbolId | None, name: str, symbol: SymbolId) -> bool:
        if symbol in self._seen:
            self._stable.pop(symbol, None)
            return False
        self._seen.add(symbol)
        state = self._states[owner].get(name)
        if not state or not state.definite or state.alias_target != symbol:
            return False
        self._stable[symbol] = _Declaration(owner, name, state)
        return True

    def register_class(
        self, node: ast.ClassDef, symbol: SymbolId, refs: dict[ast.AST, SymbolRef]
    ) -> None:
        if (
            self._record(None, node.name, symbol)
            and _plain_class(node, refs)
            and _DYNAMIC_CLASS.isdisjoint(self._states[symbol])
        ):
            self._classes.append(symbol)

    def register_function(self, node: Function, symbol: SymbolId, owner: SymbolId | None) -> None:
        if self._record(owner, node.name, symbol) and (site := _final_return(node)):
            self._scopes.add(symbol)
            self._plans[site] = symbol, isinstance(node, ast.AsyncFunctionDef)

    def alias_call(
        self, node: ast.expr, scope: SymbolId | None, path: ReceiverPath
    ) -> ReceiverPath:
        """Resolve a directly invoked local alias against its binding before reassignment."""
        if scope not in self._scopes:
            return path
        value = node.value if isinstance(node, ast.Await) else node
        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Name):
            return path
        local = self._states[scope].get(value.func.id)
        if (
            local
            and local.definite
            and len(local.binding_ids) == 1
            and local.alias_target
            and path.root in local.candidates
        ):
            return replace(path, root=local.alias_target)
        return path

    def observe(
        self, node: ast.Return, receiver: Callable[[ast.expr], ReceiverPath | None]
    ) -> None:
        key = self._plans.get(node)
        if not key or node.value is None:
            return
        path = receiver(node.value)
        if not path:
            return
        if isinstance(path.root, SymbolId) and path.root.value in _BROAD_TYPES:
            return
        if path.root != key[0]:
            self._results[key] = path

    def _live(self, symbol: SymbolId) -> bool:
        entry = self._stable.get(symbol)
        return entry is not None and self._states[entry.owner].get(entry.name) is entry.state

    def constructors(self) -> tuple[SymbolId, ...]:
        return tuple(symbol for symbol in self._classes if self._live(symbol))

    def contracts(
        self, classes: tuple[SymbolId, ...]
    ) -> Iterator[tuple[SymbolId, bool, ReceiverPath]]:
        owners = set(classes)
        for (symbol, awaited), path in self._results.items():
            if not self._live(symbol) or (symbol, awaited) in self._values.functions:
                continue
            entry = self._stable[symbol]
            if entry.owner is not None and (
                entry.owner not in owners or (entry.owner, entry.name) in self._values.fields
            ):
                continue
            yield symbol, awaited, path
