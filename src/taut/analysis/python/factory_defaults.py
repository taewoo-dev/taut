"""Collect replaceable provider defaults independently of declared return types."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from taut.analysis.contracts import FactoryDefault
from taut.analysis.python.type_annotations import ValueShape
from taut.domain.facts import SymbolRef
from taut.domain.ids import FactId, SymbolId

type Resolve = Callable[[ast.AST], SymbolRef]
type Bindings = Callable[[ast.AST], tuple[FactId, ...]]


def _generated_initializer(node: ast.ClassDef, resolve: Resolve) -> bool:
    if node.bases or node.keywords or len(node.decorator_list) != 1:
        return False
    decorator = node.decorator_list[0]
    if isinstance(decorator, ast.Call):
        for option in decorator.keywords:
            if option.arg is None:
                return False
            if option.arg == "init" and not (
                isinstance(option.value, ast.Constant) and option.value.value is True
            ):
                return False
        decorator = decorator.func
    if resolve(decorator).symbol != SymbolId("dataclasses.dataclass"):
        return False
    dynamic = {"__init__", "__post_init__", "__new__", "__getattribute__", "__setattr__"}
    return not any(
        isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name in dynamic
        for stmt in node.body
    )


def default_providers(
    node: ast.ClassDef,
    owner: SymbolId,
    fields: dict[tuple[SymbolId, str], ValueShape],
    resolve: Resolve,
) -> Iterator[FactoryDefault]:
    """A plain class-level function can be a descriptor, not an instance value."""
    if not _generated_initializer(node, resolve):
        return
    declared = Counter(
        stmt.target.id
        for stmt in node.body
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
    )
    for stmt in node.body:
        if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
            continue
        if not isinstance(stmt.value, (ast.Name, ast.Attribute)):
            continue
        name = stmt.target.id
        value = fields.get((owner, name))
        if (
            declared[name] != 1
            or value is None
            or not (value.opaque_factory or isinstance(value.target, SymbolId))
        ):
            continue
        provider = resolve(stmt.value).symbol
        if provider is not None:
            # For imported aliases, the linker must first verify Callable[..., Any].
            annotation = value.target if isinstance(value.target, SymbolId) else None
            yield FactoryDefault(owner, name, provider, annotation)


def _arguments(call: ast.Call) -> set[str | None]:
    if call.args:
        return {None}
    return {keyword.arg for keyword in call.keywords}


@dataclass(slots=True)
class _Overrides:
    # Constructor arguments replace defaults, but keep the field contract.
    # A later write through the binding or an alias invalidates both.
    injected: set[str | None] = field(default_factory=set[str | None])
    writes: set[str] = field(default_factory=set[str])

    def blocks_default(self, name: str) -> bool:
        return None in self.injected or name in self.injected or name in self.writes


class FactoryOverrides:
    """Track visible constructor arguments and attribute writes by binding identity."""

    def __init__(self) -> None:
        self._changes: dict[FactId, _Overrides] = {}

    def capture(self, value: ast.expr | None, bindings: Bindings) -> _Overrides | None:
        """Take the RHS identity before the binding may be replaced."""
        if isinstance(value, ast.Name):
            source = bindings(value)
            if len(source) == 1:
                return self._changes.setdefault(source[0], _Overrides())
        if isinstance(value, ast.Call):
            return _Overrides(_arguments(value))
        return None

    def assign(self, target: ast.Name, changed: _Overrides | None, bindings: Bindings) -> None:
        if changed is None:
            return
        for key in bindings(target):
            self._changes[key] = changed

    def invalidate(self, target: ast.Attribute, bindings: Bindings) -> None:
        for key in bindings(target.value):
            self._changes.setdefault(key, _Overrides()).writes.add(target.attr)

    def reassigned(self, field: ast.Attribute, bindings: Bindings) -> bool:
        return bool(self._changes) and any(
            field.attr in changes.writes
            for key in bindings(field.value)
            if (changes := self._changes.get(key))
        )

    def eligible(self, expression: ast.Call, bindings: Bindings) -> bool:
        callee = expression.func
        if expression.args or expression.keywords or not isinstance(callee, ast.Attribute):
            return False
        receiver = callee.value
        if isinstance(receiver, ast.Call):
            injected = _arguments(receiver)
            return None not in injected and callee.attr not in injected
        if not isinstance(receiver, ast.Name):
            return False
        for key in bindings(receiver):
            changes = self._changes.get(key)
            if changes and changes.blocks_default(callee.attr):
                return False
        return True
