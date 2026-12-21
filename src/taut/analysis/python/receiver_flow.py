"""Per-extraction receiver evidence keyed by binding occurrence, never bare names."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator

from taut.analysis.contracts import FactoryDefault, ReceiverPath, type_candidates
from taut.analysis.python.factory_defaults import FactoryOverrides
from taut.analysis.python.receiver_declarations import (
    DYNAMIC_HOOKS,
    attribute_writes,
    declared_methods,
    delegated_initializer,
    injected_pairs,
)
from taut.analysis.python.scope_flow import BindingState, join_types
from taut.analysis.python.type_annotations import ValueShape
from taut.domain.facts import SymbolRef
from taut.domain.ids import FactId, SymbolId

type Function = ast.FunctionDef | ast.AsyncFunctionDef
type FunctionKey = tuple[SymbolId, bool]


def _body_nodes(function: Function) -> Iterator[ast.AST]:
    pending: list[ast.AST] = list(reversed(function.body))
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        yield node
        pending.extend(reversed(tuple(ast.iter_child_nodes(node))))


def instance_parameter(function: Function) -> ast.arg | None:
    args = function.args.posonlyargs or function.args.args
    if not args or any(
        (d.id if isinstance(d, ast.Name) else d.attr if isinstance(d, ast.Attribute) else "")
        in {"staticmethod", "classmethod"}
        for d in function.decorator_list
    ):
        return None
    return args[0]


def is_generator(function: Function) -> bool:
    return any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in _body_nodes(function))


def _explicit_initializer(method: ast.FunctionDef, receiver: str) -> ast.Attribute | None:
    """A direct initializer on this instance, before any other executable statement."""
    body = method.body[1:] if ast.get_docstring(method) is not None else method.body
    if not body or not isinstance(body[0], ast.Expr):
        return None
    call = body[0].value
    if (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "__init__"
        and isinstance(call.func.value, ast.Name)
        and call.args
        and isinstance(call.args[0], ast.Name)
        and call.args[0].id == receiver
    ):
        # A second initializer can overwrite fields without a visible
        # self.field assignment in this method.
        if any(
            isinstance(node, ast.Call)
            and node is not call
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "__init__"
            for node in _body_nodes(method)
        ):
            return None
        return call.func
    return None


def _initializer_value(
    node: ast.Assign | ast.AnnAssign,
    hidden: set[str],
    args: dict[str, BindingState],
    shape: Callable[[ast.expr], ValueShape],
    lookup: Callable[[BindingState | None], ValueShape | None],
) -> ValueShape | None:
    if isinstance(node, ast.AnnAssign):
        return shape(node.annotation)
    value = node.value
    if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name):
        source = value.value.id
        bound = lookup(args.get(source)) if source not in hidden else None
        if bound is None or bound.target is None:
            return None
        ids = tuple(SymbolId(f"{v.value}.{value.attr}") for v in type_candidates(bound.target))
        return ValueShape(stored=ids[0] if isinstance(bound.target, SymbolId) else ids)
    if isinstance(value, ast.Name) and value.id not in hidden:
        state = args.get(value.id)
        return lookup(state) or ValueShape(state.value_type if state else None)
    return None


def _fields(
    method: Function,
    receiver: ast.arg,
    args: dict[str, BindingState],
    shape: Callable[[ast.expr], ValueShape],
    lookup: Callable[[BindingState | None], ValueShape | None],
) -> Iterator[tuple[str, ValueShape | None]]:
    """Only single, unconditional initializer writes establish definite field types."""
    direct: set[ast.stmt] = set(method.body) if method.name == "__init__" else set()
    values: dict[ast.AST, ValueShape] = {}
    hidden: set[str] = set()
    for node in _body_nodes(method):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            hidden.add(node.id)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node in direct:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value_type = _initializer_value(node, hidden, args, shape, lookup)
            if value_type is None:
                continue
            for target in targets:
                if isinstance(target, ast.Attribute):
                    values[target] = value_type
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == receiver.arg
            and receiver.arg not in hidden
            and isinstance(node.ctx, (ast.Store, ast.Del))
        ):
            yield node.attr, values.get(node)


def _class_declarations(node: ast.ClassDef) -> Counter[str]:
    declarations = Counter(
        stmt.name
        for stmt in node.body
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for statement in node.body:
        if isinstance(statement, ast.Assign):
            declarations.update(
                target.id for target in statement.targets if isinstance(target, ast.Name)
            )
    return declarations


def _direct_initializer(node: ast.ClassDef, method: Function, count: int) -> bool:
    return (
        method.name == "__init__"
        and isinstance(method, ast.FunctionDef)
        and count == 1
        and not method.decorator_list
        and not node.keywords
        and not node.decorator_list
    )


def _constructor_calls(method: ast.FunctionDef, receiver: str) -> Iterator[tuple[str, ast.expr]]:
    """Retain direct writes only, stopping at any possible change in control flow."""
    for stmt in method.body:
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Import, ast.ImportFrom)):
            break
        if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
            continue
        target = stmt.targets[0]
        if (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id == receiver
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, (ast.Name, ast.Attribute))
        ):
            yield target.attr, stmt.value.func


class ReceiverFlow:
    def __init__(self) -> None:
        self.shapes: dict[FactId, ValueShape] = {}
        self.annotations: dict[ast.expr, ValueShape] = {}
        self.functions: dict[FunctionKey, ValueShape] = {}
        self.instances: dict[FactId, SymbolId] = {}
        self.direct_receivers: set[FactId] = set()
        self.fields: dict[tuple[SymbolId, str], ValueShape] = {}
        self.returned: dict[FactId, FunctionKey] = {}
        self.properties: dict[ast.FunctionDef, ValueShape] = {}
        self.bases: list[tuple[SymbolId, SymbolId, tuple[str, ...]]] = []
        self.delegations: list[tuple[SymbolId, SymbolId, tuple[str, ...], ast.Name]] = []
        self.methods: dict[SymbolId, frozenset[str]] = {}
        self.instance_methods: list[tuple[FactId, SymbolId, str]] = []
        self.initializers: list[tuple[SymbolId, ast.Attribute, tuple[str, ...]]] = []
        self.initialized_fields: list[tuple[SymbolId, str]] = []
        self.field_constructors: list[tuple[SymbolId, str, ast.expr]] = []
        self.paths: dict[FactId, ReceiverPath] = {}
        self.receiver_members: list[tuple[FactId, ReceiverPath]] = []
        self.loop_shapes: dict[ast.Name, ValueShape] = {}
        self.alias_shapes: dict[FactId, ValueShape] = {}
        self.factory_defaults: list[tuple[FactoryDefault, BindingState | None]] = []
        self.overrides = FactoryOverrides()

    def alias(self, state: BindingState) -> ValueShape | None:
        if state.definite and len(state.binding_ids) == 1:
            return self.alias_shapes.get(next(iter(state.binding_ids)))
        return None

    def shape(self, binding: BindingState | None) -> ValueShape | None:
        if binding is None or not binding.binding_ids:
            return None
        if len(binding.binding_ids) == 1 and binding.definite:
            value = self.shapes.get(next(iter(binding.binding_ids)))
            return value.non_null if value and value.non_null and binding.non_null else value
        shapes = [self.shapes.get(key) for key in binding.binding_ids]
        if binding.definite and all(shape == shapes[0] for shape in shapes):
            return shapes[0]
        # If at least one branch carries a typed collection, preserve its
        # possible elements without selecting any individual branch.
        items = [s.element.target if s and s.element else None for s in shapes]
        if not binding.definite:
            items.append(None)
        element = join_types(items)
        return ValueShape(element=ValueShape(element)) if element else None

    def instance(self, state: BindingState | None) -> SymbolId | None:
        if state and state.definite and len(state.binding_ids) == 1:
            return self.instances.get(next(iter(state.binding_ids)))
        return None

    def register_class(
        self,
        node: ast.ClassDef,
        scopes: dict[ast.AST, SymbolId],
        states: dict[SymbolId | None, dict[str, BindingState]],
        shape: Callable[[ast.expr], ValueShape],
        base: SymbolId | None,
    ) -> None:
        owner = scopes[node]
        writes: dict[str, list[ValueShape | None]] = defaultdict(list)
        calls: list[tuple[str, ast.expr]] = []
        injections: list[tuple[str, BindingState | None]] = []
        initializer = None
        delegated = None
        declarations = _class_declarations(node)
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                name = stmt.target.id
                writes[name].append(shape(stmt.annotation))
                self._check_declarations(name, declarations, states[owner], writes)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbol = scopes[stmt]
                prop = self._method_property(
                    stmt, symbol, states[owner].get(stmt.name), declarations[stmt.name]
                )
                if prop is not None:
                    writes[stmt.name].append(prop)
                params = states[symbol]
                receiver = self._register_instance(stmt, owner, params)
                if receiver is None:
                    continue
                direct = _direct_initializer(node, stmt, declarations[stmt.name])
                if direct and isinstance(stmt, ast.FunctionDef):
                    initializer = _explicit_initializer(stmt, receiver.arg)
                    delegated = delegated_initializer(stmt, receiver.arg)
                    calls.extend(_constructor_calls(stmt, receiver.arg))
                    injections.extend(
                        (key, params.get(arg)) for key, arg in injected_pairs(stmt, receiver.arg)
                    )
                for name, candidate in _fields(stmt, receiver, params, shape, self.shape):
                    writes[name].append(candidate)
                    if direct and candidate and candidate.target:
                        self.initialized_fields.append((owner, name))
        self._publish_fields(owner, writes)
        possible = attribute_writes(node)
        declared = states[owner].keys() | writes.keys()
        if possible is None or not DYNAMIC_HOOKS.isdisjoint(declared):
            return
        hidden = writes.keys() | possible.keys()
        self.methods[owner] = frozenset(
            declared_methods(node, states[owner], scopes, declarations, hidden)
        )
        self._register_inheritance(owner, base, initializer, declared | possible.keys(), delegated)
        self._record_constructors(node, owner, calls, writes, declarations, possible)
        self._record_injections(node, owner, injections, possible, writes, declarations)

    def _record_injections(
        self,
        node: ast.ClassDef,
        owner: SymbolId,
        injections: list[tuple[str, BindingState | None]],
        possible: Counter[str],
        writes: dict[str, list[ValueShape | None]],
        declarations: Counter[str],
    ) -> None:
        if node.bases:
            return
        for name, binding in injections:
            if possible[name] != 1 or name in declarations or writes.get(name) != [None]:
                continue
            shape = self.shape(binding)
            if shape and shape.target:
                self.fields[owner, name] = shape
                self.initialized_fields.append((owner, name))

    @staticmethod
    def _check_declarations(
        name: str,
        counts: Counter[str],
        bindings: dict[str, BindingState],
        writes: dict[str, list[ValueShape | None]],
    ) -> None:
        state = bindings.get(name)
        if counts[name] or (state and len(state.binding_ids) > 1):
            writes[name].append(None)

    def _record_constructors(
        self,
        node: ast.ClassDef,
        owner: SymbolId,
        calls: list[tuple[str, ast.expr]],
        writes: dict[str, list[ValueShape | None]],
        declarations: Counter[str],
        possible: Counter[str],
    ) -> None:
        if not calls or node.bases:
            return
        for name, callee in calls:
            # A lone unknown receiver write can be refined from its runtime callee.
            if possible[name] == 1 and name not in declarations and writes.get(name) == [None]:
                self.field_constructors.append((owner, name, callee))

    def _method_property(
        self, method: Function, symbol: SymbolId, binding: BindingState | None, declarations: int
    ) -> ValueShape | None:
        """Only the final, unconditional declaration supplies a member contract."""
        if (
            declarations != 1
            or not binding
            or not binding.definite
            or len(binding.binding_ids) != 1
            or binding.alias_target != symbol
        ):
            self.functions.pop((symbol, isinstance(method, ast.AsyncFunctionDef)), None)
            return None
        return self.properties.get(method) if isinstance(method, ast.FunctionDef) else None

    def _register_instance(
        self, method: Function, owner: SymbolId, params: dict[str, BindingState]
    ) -> ast.arg | None:
        receiver = instance_parameter(method)
        if receiver and receiver.arg in params:
            for key in params[receiver.arg].binding_ids:
                self.instances[key] = owner
                if not method.decorator_list:
                    self.direct_receivers.add(key)
        return receiver

    def _register_inheritance(
        self,
        owner: SymbolId,
        base: SymbolId | None,
        initializer: ast.Attribute | None,
        declared: set[str],
        delegated: ast.Name | None,
    ) -> None:
        if initializer is not None:
            self.initializers.append((owner, initializer, tuple(sorted(declared))))
        if base is not None:
            blocked = tuple(sorted(declared))
            if "__init__" not in declared:
                self.bases.append((owner, base, blocked))
            elif delegated is not None:
                self.delegations.append((owner, base, blocked, delegated))

    def receiver_bases(
        self, resolutions: dict[ast.AST, SymbolRef]
    ) -> tuple[tuple[SymbolId, SymbolId, tuple[str, ...]], ...]:
        # The function body is deferred. Its own scope decides whether "super" is builtin.
        return tuple(self.bases) + tuple(
            (owner, base, blocked)
            for owner, base, blocked, node in self.delegations
            if (ref := resolutions.get(node)) and ref.symbol == SymbolId("builtins.super")
        )

    def record_method(
        self, node: ast.Attribute, fact_id: FactId, lookup: Callable[[str], BindingState | None]
    ) -> None:
        if not isinstance(node.value, ast.Name) or not isinstance(node.ctx, ast.Load):
            return
        binding = lookup(node.value.id)
        if not binding or binding.binding_ids.isdisjoint(self.direct_receivers):
            return
        owner = self.instance(binding)
        if owner and node.attr in self.methods.get(owner, ()):
            self.instance_methods.append((fact_id, owner, node.attr))

    def _publish_fields(self, owner: SymbolId, writes: dict[str, list[ValueShape | None]]) -> None:
        for name, options in writes.items():
            # An instance attribute can shadow a method of the same name.
            method = SymbolId(f"{owner.value}.{name}")
            self.functions.pop((method, False), None)
            self.functions.pop((method, True), None)
            first = options[0]
            if first and all(s == first for s in options):
                self.fields[owner, name] = first
            else:
                target = join_types([s.target if s else None for s in options])
                stored = join_types([s.stored if s else None for s in options])
                self.fields[owner, name] = ValueShape(target, stored=stored)
