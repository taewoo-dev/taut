"""Resolve receiver values separately from function and module identities."""

from __future__ import annotations

import ast
from dataclasses import replace
from typing import Protocol

from taut.analysis.contracts import ReceiverPath, TypeTarget, type_candidates
from taut.analysis.python.known_types import member_type, returned_type, supports_member
from taut.analysis.python.member_links import method_reference
from taut.analysis.python.operator_types import DEFAULT_TYPES, binary_result
from taut.analysis.python.receiver_flow import FunctionKey, ReceiverFlow
from taut.analysis.python.scope_flow import BindingState, join_types
from taut.analysis.python.type_annotations import ValueShape
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import FactId, SymbolId
from taut.domain.provenance import Provenance

_LITERALS: dict[type[ast.AST], SymbolId] = {
    ast.Dict: SymbolId("builtins.dict"),
    ast.DictComp: SymbolId("builtins.dict"),
    ast.List: SymbolId("builtins.list"),
    ast.ListComp: SymbolId("builtins.list"),
    ast.Set: SymbolId("builtins.set"),
    ast.SetComp: SymbolId("builtins.set"),
    ast.Tuple: SymbolId("builtins.tuple"),
    ast.JoinedStr: SymbolId("builtins.str"),
}


class _ValueTypeHost(Protocol):
    class_symbols: set[SymbolId]
    _typed_members: dict[ast.AST, TypeTarget]
    variable_symbols: set[SymbolId]

    _values: ReceiverFlow

    def _lookup_binding_state(self, name: str) -> BindingState | None: ...
    def _lookup_type(self, name: str) -> TypeTarget | None: ...
    def _resolved_binding_ids(self, node: ast.AST) -> tuple[FactId, ...]: ...
    def _resolve(self, node: ast.AST) -> SymbolRef: ...
    def _written_name(self, node: ast.AST) -> str: ...
    def _provenance(self, node: ast.AST) -> Provenance: ...
    def _symbol(self, value: str) -> SymbolId: ...
    def _value_type(self, node: ast.AST) -> TypeTarget | None: ...
    def _is_value_receiver(self, node: ast.AST) -> bool: ...


class PythonValueTypesMixin(_ValueTypeHost):
    def _literal_member(self, node: ast.Call) -> TypeTarget | None:
        """A literal builtin getattr captures the method on the current receiver."""
        if node.keywords or len(node.args) not in {2, 3}:
            return None
        receiver, attribute = node.args[:2]
        if (
            not isinstance(receiver, ast.Name)
            or not isinstance(attribute, ast.Constant)
            or not isinstance(attribute.value, str)
            or not attribute.value.isidentifier()
            or isinstance(node.args[-1], ast.Starred)
            or self._resolve(node.func).symbol != SymbolId("builtins.getattr")
        ):
            return None
        typed = self._lookup_type(receiver.id)
        if not typed:
            return None
        members = {
            self._symbol(f"{owner.value}.{attribute.value}")
            for owner in type_candidates(typed)
            if owner.value not in {"typing.Any", "typing_extensions.Any", "builtins.object"}
            and supports_member(owner, attribute.value)
        }
        if len(node.args) == 3:
            # The fallback may be another captured member or an arbitrary
            # callable. Never promote either path to a definite invocation.
            default = node.args[2]
            if isinstance(default, (ast.Name, ast.Attribute)):
                ref = self._resolve(default)
                if default in self._typed_members:
                    members.update((ref.symbol,) if ref.symbol else ref.candidates)
        elif isinstance(typed, SymbolId) and members:
            return next(iter(members))
        return tuple(sorted(members)) or None

    def _result_origin(self, node: ast.AST) -> FunctionKey | None:
        if isinstance(node, ast.Name):
            state = self._lookup_binding_state(node.id)
            if state and state.definite and len(state.binding_ids) == 1:
                return self._values.returned.get(next(iter(state.binding_ids)))
            return None
        awaited = isinstance(node, ast.Await)
        value = node.value if isinstance(node, ast.Await) else node
        if isinstance(value, ast.Call):
            if isinstance(value.func, ast.Attribute) and isinstance(value.func.value, ast.Name):
                owner = self._values.instance(self._lookup_binding_state(value.func.value.id))
                if owner and (owner, value.func.attr) not in self._values.fields:
                    method = self._symbol(f"{owner.value}.{value.func.attr}")
                    if (method, awaited) in self._values.functions:
                        return method, awaited
            callee = self._resolve(value.func)
            if callee.state is ResolutionState.RESOLVED and callee.symbol is not None:
                return callee.symbol, awaited
        return None

    def _literal_items(self, values: list[ast.expr]) -> ValueShape | None:
        if not values:
            return None
        targets = [self._value_type(item) for item in values]
        element = join_types(targets)
        return ValueShape(element) if element else None

    def _mapping_lookup(self, node: ast.Call) -> ValueShape | None:
        if (
            not isinstance(node.func, ast.Attribute)
            or node.func.attr != "get"
            or node.keywords
            or len(node.args) not in {1, 2}
            or any(isinstance(arg, ast.Starred) for arg in node.args)
        ):
            return None
        mapping = self._shape_of(node.func.value)
        if mapping is None or not mapping.mapping or mapping.element is None:
            return None
        item = mapping.element
        if len(node.args) == 2:
            default = node.args[1]
            if not isinstance(default, ast.Constant) or default.value is not None:
                return ValueShape(join_types([item.target, self._value_type(default)]))
        # Only an absent key or a nullable value can yield None. A default
        # of an unknown type above must stay uncertain even after a guard.
        if item.non_null is not None:
            return item
        return ValueShape(join_types([item.target, None]), non_null=item)

    def _replacement_type(self, node: ast.Call) -> TypeTarget | None:
        # dataclasses.replace constructs the same declared class. Do not
        # transfer literal contents, narrowed field values, or fixture approval.
        if (
            len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and all(k.arg is not None for k in node.keywords)
            and (ref := self._resolve(node.func)).symbol is not None
            and ref.symbol.value == "dataclasses.replace"
        ):
            return self._lookup_type(node.args[0].id)
        return None

    def _default_shape(self, node: ast.BoolOp) -> ValueShape | None:
        if not isinstance(node.op, ast.Or) or len(node.values) != 2:
            return None
        source, default = node.values
        shape = self._shape_of(source) if not isinstance(source, ast.BoolOp) else None
        present = shape.non_null if shape else None
        if (
            present
            and isinstance(present.target, SymbolId)
            and isinstance(source, ast.Name)
            and isinstance(default, ast.Call)
            and self._resolve(default.func).symbol == present.target
        ):
            # A matching constructor also preserves the original dependency shape.
            return present
        # A fallback alone says nothing about a truthy left-hand value.
        target = present.target if present else self._value_type(source)
        if (
            isinstance(target, SymbolId)
            and target in DEFAULT_TYPES
            and self._value_type(default) == target
        ):
            return ValueShape(target)
        return None

    def _collection_shape(self, node: ast.List | ast.Tuple | ast.Dict) -> ValueShape | None:
        if (
            isinstance(node, (ast.List, ast.Tuple))
            and isinstance(node.ctx, ast.Load)
            and node.elts
            and not any(isinstance(item, ast.Starred) for item in node.elts)
        ):
            positions = tuple(ValueShape(self._value_type(item)) for item in node.elts)
            target = join_types([shape.target for shape in positions])
            if target is not None:
                entry = ValueShape(target)
                return ValueShape(
                    _LITERALS[type(node)],
                    element=entry,
                    iteration=entry,
                    positions=positions,
                    literal=True,
                )
        if isinstance(node, ast.List) and isinstance(node.ctx, ast.Load) and not node.elts:
            return ValueShape(_LITERALS[ast.List], literal=True)
        if isinstance(node, ast.Dict) and not any(k is None for k in node.keys):
            items = self._literal_items(node.values)
            keys = self._literal_items([key for key in node.keys if key is not None])
            if items or keys:
                return ValueShape(_LITERALS[ast.Dict], element=items, iteration=keys, mapping=True)
        return None

    def _call_shape(self, node: ast.Call) -> ValueShape | None:
        if lookup := self._mapping_lookup(node):
            return lookup
        if target_type := self._replacement_type(node):
            return ValueShape(target_type)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"keys", "values", "items"}
            and not node.args
            and not node.keywords
        ):
            collection = self._shape_of(node.func.value)
            if collection and collection.mapping:
                if node.func.attr == "items":
                    pair = (
                        collection.iteration or ValueShape(),
                        collection.element or ValueShape(),
                    )
                    return ValueShape(iteration=ValueShape(positions=pair))
                return ValueShape(
                    iteration=collection.element
                    if node.func.attr == "values"
                    else collection.iteration
                )
        return None

    def _field_shape(self, node: ast.Attribute) -> ValueShape | None:
        shape = self._declared_field(node)
        if (
            shape
            and shape.called
            and self._values.overrides.reassigned(node, self._resolved_binding_ids)
        ):
            return None
        return shape

    def _declared_field(self, node: ast.Attribute) -> ValueShape | None:
        if isinstance(node.value, ast.Name):
            owner = self._values.instance(self._lookup_binding_state(node.value.id))
            if owner:
                return self._values.fields.get((owner, node.attr))
        typed = self._value_type(node.value)
        if isinstance(typed, SymbolId):
            return self._values.fields.get((typed, node.attr))
        return None

    def _binding_path(self, name: str) -> ReceiverPath | None:
        binding = self._lookup_binding_state(name)
        if not binding:
            return None
        if binding.definite and len(binding.binding_ids) == 1:
            path = self._values.paths.get(next(iter(binding.binding_ids)))
            if path is not None:
                index = len(path.steps)
                if binding.non_null and index not in path.guarded:
                    return replace(path, guarded=(*path.guarded, index))
                return path
        owner = binding.value_type or self._values.instance(binding)
        return ReceiverPath(owner) if owner else None

    def _invoked_shape(self, node: ast.Call | ast.Await) -> ValueShape | None:
        value = node.value if isinstance(node, ast.Await) else node
        if not isinstance(value, ast.Call):
            return None
        function = value.func
        if isinstance(function, ast.Name):
            shape = self._values.shape(self._lookup_binding_state(function.id))
        elif (
            isinstance(function, ast.Attribute)
            and self._values.fields
            and isinstance(function.value, ast.Name)
        ):
            shape = self._field_shape(function)
        else:
            return None
        if shape and shape.called and shape.called[0] == isinstance(node, ast.Await):
            return shape.called[1]
        return None

    def _invoked_path(self, node: ast.Call | ast.Await) -> ReceiverPath | None:
        if (result := self._invoked_shape(node)) and result.target:
            return ReceiverPath(result.target)
        expr = node.value if isinstance(node, ast.Await) else node
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
            state = self._lookup_binding_state(expr.func.id)
            shape = self._values.shape(state)
            if shape and shape.target:
                # A typed instance is callable only if the linked declaration
                # has a callable alias or __call__, never by constructing its type.
                return ReceiverPath(shape.target, isinstance(node, ast.Await), invoked_value=True)
        return None

    def _result_shape(self, node: ast.Call | ast.Await) -> ValueShape | None:
        if result := self._invoked_shape(node):
            return result
        key = self._result_origin(node)
        return self._values.functions.get(key) if key else None

    def _shape_of(self, node: ast.AST) -> ValueShape | None:
        if isinstance(node, ast.Name):
            return self._values.shape(self._lookup_binding_state(node.id))
        if isinstance(node, ast.Subscript):
            container = self._shape_of(node.value)
            return container.indexed(node.slice) if container else None
        if isinstance(node, ast.Attribute):
            return self._field_shape(node)
        if isinstance(node, ast.BoolOp):
            return self._default_shape(node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Dict)):
            return self._collection_shape(node)
        if isinstance(node, ast.Call) and (shape := self._call_shape(node)):
            return shape
        if isinstance(node, (ast.Call, ast.Await)):
            return self._result_shape(node)
        return None

    def _attribute_type(self, node: ast.Attribute) -> TypeTarget | None:
        if isinstance(node.value, ast.Name):
            instance = self._values.instance(self._lookup_binding_state(node.value.id))
            if instance and (field := self._values.fields.get((instance, node.attr))):
                return field.target
        owner = self._value_type(node.value)
        if isinstance(owner, SymbolId) and (field := self._values.fields.get((owner, node.attr))):
            return field.target
        return member_type(owner, node.attr) if isinstance(owner, SymbolId) else None

    def _call_type(self, node: ast.Call | ast.Await) -> TypeTarget | None:
        if isinstance(node, ast.Call) and (lookup := self._mapping_lookup(node)):
            return lookup.target
        if shape := self._invoked_shape(node):
            return shape.target
        key = self._result_origin(node)
        if key:
            symbol, awaited = key
            if not awaited and symbol.value == "dataclasses.replace" and isinstance(node, ast.Call):
                return self._replacement_type(node)
            if not awaited and symbol in self.class_symbols:
                return symbol
            contract = self._values.functions.get(key)
            if contract:
                return contract.target
            return returned_type(symbol, awaited=awaited)
        return None

    def _operand_type(self, node: ast.expr) -> TypeTarget | None:
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return self._symbol("builtins.int")
        return self._value_type(node)

    def _constant_type(self, node: ast.Constant) -> SymbolId | None:
        if isinstance(node.value, str):
            return self._symbol("builtins.str")
        if isinstance(node.value, bytes):
            return self._symbol("builtins.bytes")
        return None

    def _value_type(self, node: ast.AST) -> TypeTarget | None:
        if isinstance(node, ast.Constant):
            return self._constant_type(node)
        if isinstance(node, ast.Name):
            return self._lookup_type(node.id)
        if isinstance(node, ast.Attribute):
            return self._attribute_type(node)
        if isinstance(node, (ast.Call, ast.Await)):
            return self._call_type(node)
        if isinstance(node, ast.BinOp) and isinstance(
            node.op, (ast.Div, ast.Sub, ast.Add, ast.Mult)
        ):
            return binary_result(
                node.op, self._operand_type(node.left), self._operand_type(node.right)
            )
        if isinstance(node, ast.IfExp):
            return join_types([self._value_type(node.body), self._value_type(node.orelse)])
        if isinstance(node, (ast.BoolOp, ast.Subscript)):
            shape = self._shape_of(node)
            return shape.target if shape else None
        return _LITERALS.get(type(node))

    def _is_value_receiver(self, node: ast.AST) -> bool:
        if isinstance(node, (ast.Call, ast.Await)):
            return True
        if isinstance(node, ast.Attribute):
            return self._is_value_receiver(node.value)
        return isinstance(node, ast.Name) and self._value_type(node) is not None

    def _resolve_attribute(self, node: ast.Attribute) -> SymbolRef:
        name, provenance = self._written_name(node), self._provenance(node)
        if isinstance(node.value, ast.Name):
            owner = self._values.instance(self._lookup_binding_state(node.value.id))
            field = self._values.fields.get((owner, node.attr)) if owner else None
            if field and field.stored:
                self._typed_members[node], ref = method_reference(field.stored, name, provenance)
                return ref
        typed = self._value_type(node.value)
        if typed is not None:
            return self._typed_attribute(node, typed, name, provenance)
        # A member on a returned value needs value-type evidence. Appending its
        # name to the factory symbol fabricates calls such as Client.get.json.
        if self._is_value_receiver(node.value):
            return SymbolRef(name, ResolutionState.UNRESOLVED, None, (), provenance)
        base = self._resolve(node.value)
        if base.state is ResolutionState.RESOLVED and base.symbol is not None:
            if base.symbol in self.variable_symbols:
                return SymbolRef(name, ResolutionState.UNRESOLVED, None, (), provenance)
            return SymbolRef(
                name,
                ResolutionState.RESOLVED,
                self._symbol(f"{base.symbol.value}.{node.attr}"),
                (),
                provenance,
            )
        candidates = tuple(self._symbol(f"{item.value}.{node.attr}") for item in base.candidates)
        return SymbolRef(name, base.state, None, candidates, provenance)

    def _typed_attribute(
        self, node: ast.Attribute, typed: TypeTarget, name: str, provenance: Provenance
    ) -> SymbolRef:
        if isinstance(typed, tuple):
            typed = tuple(owner for owner in typed if supports_member(owner, node.attr))
            if not typed:
                return SymbolRef(name, ResolutionState.UNRESOLVED, None, (), provenance)
        elif typed and not supports_member(typed, node.attr):
            return SymbolRef(name, ResolutionState.UNRESOLVED, None, (), provenance)
        self._typed_members[node] = typed
        if isinstance(typed, tuple):
            candidates = tuple(self._symbol(f"{item.value}.{node.attr}") for item in typed)
            state = ResolutionState.AMBIGUOUS if len(typed) > 1 else ResolutionState.CONDITIONAL
            return SymbolRef(name, state, None, candidates, provenance)
        return SymbolRef(
            name,
            ResolutionState.RESOLVED,
            self._symbol(f"{typed.value}.{node.attr}"),
            (),
            provenance,
        )
