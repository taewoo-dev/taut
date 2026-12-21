"""Attach type evidence to lexical bindings and restrict it to the proven paths."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import replace
from functools import cached_property

from taut.analysis.contracts import (
    FactoryDefault,
    ManagedItem,
    ModuleTypeLinks,
    ReceiverPath,
    TypeTarget,
)
from taut.analysis.python.callable_types import callable_declarations, callable_returns
from taut.analysis.python.factory_defaults import default_providers
from taut.analysis.python.guard_flow import PythonGuardFlowVisitor
from taut.analysis.python.inferred_returns import ReturnInference
from taut.analysis.python.receiver_flow import Function, FunctionKey, is_generator
from taut.analysis.python.scope_flow import BindingState, join_types
from taut.analysis.python.type_annotations import ValueShape, annotation_shape
from taut.domain.ids import FactId, SymbolId

_HTTP_CLIENTS = frozenset(
    {"httpx.Client", "httpx.AsyncClient", "requests.Session", "requests.sessions.Session"}
)


class PythonFlowVisitor(PythonGuardFlowVisitor):
    @cached_property
    def _inference(self) -> ReturnInference:
        return ReturnInference(self.binding_states, self._values)

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        self._inference.observe(node, self._receiver_path)

    def _shape_annotation(self, node: ast.expr) -> ValueShape:
        if node not in self._values.annotations:
            self._enter_type_resolution()
            try:
                shape = annotation_shape(
                    node, self._resolve, self._lookup_binding_state, alias=self._values.alias
                )
                self._values.annotations[node] = shape
                self._annotation_types[node] = shape.target
            finally:
                self._leave_type_resolution()
        return self._values.annotations[node]

    def _annotation_type(self, node: ast.expr | None) -> TypeTarget | None:
        return self._shape_annotation(node).target if node is not None else None

    def _register_class(self, node: ast.ClassDef) -> None:
        symbol = self.node_scopes[node]
        if self.scopes[symbol].parent is None and not self._branch_baselines:
            self._inference.register_class(node, symbol, self._resolutions)
        base = None
        if (
            len(node.bases) == 1
            and isinstance(node.bases[0], (ast.Name, ast.Attribute))
            and not node.keywords
            and not node.decorator_list
        ):
            base = self._resolve(node.bases[0]).symbol
        self._values.register_class(
            node, self.node_scopes, self.binding_states, self._shape_annotation, base
        )
        if node.decorator_list:
            for item in default_providers(
                node, self.node_scopes[node], self._values.fields, self._resolve
            ):
                self._values.factory_defaults.append((item, self._default_binding(item)))

    def _default_binding(self, item: FactoryDefault) -> BindingState | None:
        # A local symbol can be redefined after the class captured its default.
        module, _, name = item.provider.value.rpartition(".")
        if module == self.source.module_id.value:
            return self.binding_states[None].get(name)
        return None

    def _register_variadics(self, node: Function, symbol: SymbolId) -> None:
        """The annotations on *args and **kwargs describe items, not the container."""
        for argument in (node.args.vararg, node.args.kwarg):
            if argument is None:
                continue
            variadic = argument is node.args.vararg
            owner = self._symbol("builtins.tuple" if variadic else "builtins.dict")
            value = self._shape_annotation(argument.annotation) if argument.annotation else None
            collection = ValueShape(
                owner,
                element=value,
                iteration=value if variadic else ValueShape(self._symbol("builtins.str")),
                mapping=not variadic,
            )
            state = self.binding_states[symbol][argument.arg]
            self._write_binding(symbol, argument.arg, replace(state, value_type=owner))
            for key in state.binding_ids:
                self._values.shapes[key] = collection

    def _register_function(self, node: Function, symbol: SymbolId) -> None:
        if self._exported_callable(symbol) and not self._branch_baselines:
            self._inference.register_function(node, symbol, self.current_scope)
        self._register_variadics(node, symbol)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if arg.annotation is None:
                continue
            shape = self._shape_annotation(arg.annotation)
            for key in self.binding_states[symbol][arg.arg].binding_ids:
                self._values.shapes[key] = replace(shape) if shape.element else shape
        awaited = isinstance(node, ast.AsyncFunctionDef)
        self._values.functions.pop((symbol, True), None)
        self._values.functions.pop((symbol, False), None)
        self._register_context_manager(node, symbol)
        if not node.returns:
            return
        if self.current_scope in self.class_symbols and (
            self._branch_baselines or is_generator(node)
        ):
            # Conditional definitions have no unique implementation. Calling
            # a generator returns an iterator, never its annotated item type.
            return
        if not node.decorator_list:
            self._values.functions[symbol, awaited] = self._shape_annotation(node.returns)
        elif (
            isinstance(node, ast.FunctionDef)
            and self.current_scope in self.class_symbols
            and len(node.decorator_list) == 1
            and self._resolve(node.decorator_list[0]).symbol == SymbolId("builtins.property")
        ):
            self._values.properties[node] = self._shape_annotation(node.returns)

    def _remember_alias(self, target: ast.Name, expression: ast.expr) -> None:
        if not isinstance(expression, (ast.Subscript, ast.BinOp, ast.Name)):
            return
        if isinstance(expression, ast.Name):
            source = self._lookup_binding_state(expression.id)
            shape = self._values.alias(source) if source else None
        elif isinstance(expression, ast.BinOp) and not isinstance(expression.op, ast.BitOr):
            return
        else:
            shape = self._shape_annotation(expression)
        if shape and (
            shape.non_null
            or shape.element
            or shape.iteration
            or shape.factory
            or shape.manager
            or shape.called
            or shape.awaited
            or shape.opaque_factory
        ):
            for key in self._resolved_binding_ids(target):
                self._values.alias_shapes[key] = shape

    def _unpack_values(self, target: ast.expr, value: ast.expr) -> None:
        source = self._shape_of(value)
        if not isinstance(target, (ast.List, ast.Tuple)) or source is None:
            return
        if any(isinstance(element, ast.Starred) for element in target.elts):
            return
        items = source.positions
        if not items and source.iteration is not None:
            items = (source.iteration,) * len(target.elts)
        if len(items) != len(target.elts):
            return
        for element, shape in zip(target.elts, items, strict=True):
            if isinstance(element, ast.Name):
                self._assignment_types[element] = shape.target, None
                self._values.loop_shapes[element] = shape

    def _assignment_path(self, value: ast.expr | None, *, typed: bool) -> ReceiverPath | None:
        """Capture the RHS before rebinding, even for broadly typed callables."""
        if value is None:
            return None
        if typed and not isinstance(value, (ast.Name, ast.Attribute)):
            return None
        if isinstance(value, ast.Name) and not self._values.paths:
            return None
        path = self._receiver_path(value)
        return path if path and path.requires_link else None

    def _remember_value(
        self,
        target: ast.Name,
        shape: ValueShape | None,
        origin: FunctionKey | None,
        path: ReceiverPath | None = None,
    ) -> None:
        if shape is None and origin is None and path is None:
            return
        state = self._lookup_binding_state(target.id)
        if state:
            for key in state.binding_ids:
                if shape:
                    self._values.shapes[key] = shape
                if origin:
                    self._values.returned[key] = origin
                if path is not None:
                    self._values.paths[key] = path

    def _observe_collection_call(self, node: ast.Call) -> None:
        method = node.func
        if not isinstance(method, ast.Attribute) or not isinstance(method.value, ast.Name):
            return
        if method.attr == "append" and len(node.args) == 1:
            self._update_collection(method.value, None, node.args[0], append=True)
        elif method.attr in {
            "clear",
            "pop",
            "remove",
            "reverse",
            "sort",
            "insert",
            "extend",
            "update",
            "setdefault",
        }:
            self._update_collection(method.value, None, None)

    def _update_collection(
        self,
        name: ast.Name,
        index: ast.expr | None,
        expression: ast.expr | None,
        *,
        append: bool = False,
    ) -> None:
        """Never reuse a stale literal slot after an observed in-place write."""
        previous = self._shape_of(name)
        if not previous or (not previous.element and not previous.literal):
            return
        value = self._value_type(expression) if expression else None
        exact = not self._branch_baselines and previous.literal and not previous.mapping
        positions = list(previous.positions)
        if append and exact and len(positions) < 64 and (positions or not previous.element):
            positions.append(ValueShape(value))
        elif (
            exact
            and isinstance(index, ast.Constant)
            and type(index.value) is int
            and 0 <= index.value < len(positions)
        ):
            positions[index.value] = ValueShape(value)
        else:
            positions.clear()
        if positions:
            target = join_types([p.target for p in positions])
        else:
            initial = previous.element.target if previous.element else None
            target = join_types([initial, value])
        element = ValueShape(target)
        revised = replace(
            previous,
            element=element,
            positions=tuple(positions),
            iteration=previous.iteration if previous.mapping else element,
        )
        # Aliases of the same collection share shape identity. Equivalent
        # type annotations on distinct parameters are independent objects.
        for key, current in self._values.shapes.items():
            if current is previous:
                self._values.shapes[key] = revised

    def _receiver_path(self, node: ast.expr, depth: int = 0) -> ReceiverPath | None:
        """Describe only paths rooted in a known type or a resolved callee."""
        if depth > 12:
            return None
        if isinstance(node, ast.Name):
            return self._binding_path(node.id)

        awaited = isinstance(node, ast.Await)
        expr = node.value if isinstance(node, ast.Await) else node
        if isinstance(node, (ast.Call, ast.Await)) and (path := self._invoked_path(node)):
            return path
        if member := self._member_path(expr, awaited, depth):
            return member
        if isinstance(expr, ast.Call) and (origin := self._result_origin(node)):
            return self._inference.alias_call(node, self.current_scope, ReceiverPath(*origin))
        owner = self._value_type(node)
        return ReceiverPath(owner) if owner else None

    def _member_path(self, expr: ast.expr, awaited: bool, depth: int) -> ReceiverPath | None:
        member = expr.func if isinstance(expr, ast.Call) else expr
        if isinstance(member, ast.Attribute) and not (awaited and not isinstance(expr, ast.Call)):
            if self._values.overrides.reassigned(member, self._resolved_binding_ids):
                return None
            source = self._receiver_path(member.value, depth + 1)
            if source and len(source.steps) < 12:
                step = member.attr, awaited if isinstance(expr, ast.Call) else None
                return replace(source, steps=(*source.steps, step))
        return None

    def _record_member(self, node: ast.AST, fact_id: FactId) -> None:
        super()._record_member(node, fact_id)
        if node in self._typed_members:
            return
        if isinstance(node, ast.Attribute):
            self._values.record_method(node, fact_id, self._lookup_binding_state)
            path = self._receiver_path(node.value)
        elif isinstance(node, ast.Name) and self._values.paths:
            value = self._receiver_path(node)
            if not value or not value.steps:
                return
            name, mode = value.steps[-1]
            if mode is not None or len(value.steps) in dict(value.entered):
                return
            path = replace(value, steps=value.steps[:-1], bound_member=name)
        else:
            return
        if path and path.requires_link:
            self._values.receiver_members.append((fact_id, path))

    def _exported_callable(self, symbol: SymbolId) -> bool:
        parent = self.scopes[symbol].parent
        return parent is None or parent in self.class_symbols

    def _manager_contracts(
        self, declarations: tuple[tuple[SymbolId, ValueShape], ...]
    ) -> Iterator[tuple[SymbolId, bool, ValueShape, bool]]:
        for (key, mode), (symbol, item) in self._local_contexts.items():
            if not self._exported_callable(symbol):
                continue
            parent = self.scopes[symbol].parent
            name = symbol.value.rpartition(".")[2]
            state = self.binding_states[parent].get(name)
            if (
                state
                and state.definite
                and state.binding_ids == frozenset({key})
                and state.alias_target == symbol
                and (parent, name) not in self._values.fields
            ):
                yield symbol, mode, item, False
        for symbol, shape in declarations:
            if shape.factory:
                mode, item = shape.factory
                yield (
                    symbol,
                    mode,
                    item,
                    symbol.value.rpartition(".")[0] == self.source.module_id.value,
                )

    def _constructor_fields(self) -> Iterator[tuple[SymbolId, str, SymbolId]]:
        # Class registration runs before method bodies. Use only runtime callee
        # resolutions from the initializer's scope after those bodies ran.
        if self._wildcard_import:
            return
        for owner, name, callee in self._values.field_constructors:
            ref = self._resolutions.get(callee)
            if ref and ref.symbol:
                yield owner, name, ref.symbol

    def type_links(self) -> ModuleTypeLinks:
        declarations = tuple(
            callable_declarations(self.source.module_id, self.binding_states[None], self._values)
        )
        constructors = tuple(self._constructor_fields())
        clients = tuple(entry for entry in constructors if entry[2].value in _HTTP_CLIENTS)
        classes = () if self._wildcard_import else self._inference.constructors()
        return replace(
            super().type_links(),
            constructible=classes,
            callable_returns=tuple(callable_returns(declarations)),
            inferred_returns=()
            if self._wildcard_import
            else tuple(self._inference.contracts(classes)),
            factory_defaults=tuple(
                item
                for item, original in self._values.factory_defaults
                if self._default_binding(item) is original
            ),
            opaque_factories=tuple(
                self._child_symbol(None, name)
                for name, state in self.binding_states[None].items()
                if (alias := self._values.alias(state)) and alias.opaque_factory
            ),
            managed_items=tuple(
                ManagedItem(
                    symbol,
                    mode,
                    item.target,
                    item.non_null.target if item.non_null else None,
                    alias,
                )
                for symbol, mode, item, alias in self._manager_contracts(declarations)
                if item.target is not None
            ),
            receiver_bases=self._values.receiver_bases(self._resolutions),
            instance_methods=tuple(self._values.instance_methods),
            constructed_fields=tuple(e for e in constructors if e[2].value not in _HTTP_CLIENTS),
            initializers=tuple(
                (owner, SymbolId(ref.symbol.value.removesuffix(".__init__")), blocked)
                for owner, call, blocked in self._values.initializers
                if (ref := self._resolutions.get(call))
                and ref.symbol
                and ref.symbol.value.endswith(".__init__")
            ),
            initialized_fields=tuple(self._values.initialized_fields)
            + tuple((owner, name) for owner, name, _ in clients),
            returns=tuple(
                (symbol, awaited, shape.target)
                for (symbol, awaited), shape in self._values.functions.items()
                if shape.target is not None and self._exported_callable(symbol)
            ),
            receiver_members=tuple(self._values.receiver_members),
            non_null_returns=tuple(
                (symbol, awaited, shape.non_null.target)
                for (symbol, awaited), shape in self._values.functions.items()
                if shape.non_null
                and shape.non_null.target is not None
                and self._exported_callable(symbol)
            ),
            fields=tuple(
                (owner, field, shape.target)
                for (owner, field), shape in self._values.fields.items()
                if shape.target is not None
            )
            + clients,
            non_null_fields=tuple(
                (owner, field, shape.non_null.target)
                for (owner, field), shape in self._values.fields.items()
                if shape.non_null and shape.non_null.target is not None
            ),
        )
