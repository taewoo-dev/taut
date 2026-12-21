"""Resolve annotated receivers and element types without executing type expressions."""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass

from taut.analysis.contracts import TypeTarget
from taut.analysis.python.known_types import OPAQUE_TYPES, collection_type
from taut.analysis.python.scope_flow import BindingState, join_types
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import SymbolId

_ANNOTATED = frozenset({"typing.Annotated", "typing_extensions.Annotated"})
TYPE_ALIAS = frozenset({"typing.TypeAlias", "typing_extensions.TypeAlias"})
_OPTIONAL = frozenset({"typing.Optional", "typing_extensions.Optional"})
_UNION = frozenset({"typing.Union", "typing_extensions.Union"})
_SEQUENCE = frozenset(
    {
        "builtins.list",
        "typing.List",
        "typing.Sequence",
        "typing.MutableSequence",
        "collections.abc.Sequence",
        "collections.abc.MutableSequence",
    }
)
_ITERABLE = frozenset(
    {
        "builtins.set",
        "builtins.frozenset",
        "typing.Set",
        "typing.Iterable",
        "typing.Iterator",
        "typing.AsyncIterable",
        "typing.AsyncIterator",
        "collections.abc.AsyncIterator",
        "collections.abc.AsyncIterable",
        "collections.abc.Iterable",
        "collections.abc.Iterator",
        "typing.FrozenSet",
    }
)
_MAPPING = frozenset(
    {
        "builtins.dict",
        "typing.Dict",
        "typing.Mapping",
        "typing.MutableMapping",
        "collections.abc.Mapping",
        "collections.abc.MutableMapping",
    }
)
_TUPLE = frozenset({"typing.Tuple", "builtins.tuple"})
# These psycopg generics parameterize the row, leaving the receiver unchanged.
# Match the resolved origin only. A project-defined Connection[T] may implement
# an entirely different protocol, or produce a different type on subscription.
_PSYCOPG_ROW_TYPES = frozenset(
    {
        "psycopg.Connection",
        "psycopg.AsyncConnection",
        "psycopg.Cursor",
        "psycopg.AsyncCursor",
        "psycopg.connection.Connection",
        "psycopg.connection_async.AsyncConnection",
    }
)
_MANAGERS = {
    "contextlib.AbstractContextManager": False,
    "contextlib.AbstractAsyncContextManager": True,
    "typing.ContextManager": False,
    "typing.AsyncContextManager": True,
    "typing_extensions.ContextManager": False,
    "typing_extensions.AsyncContextManager": True,
}
_CALLABLE = frozenset({"typing.Callable", "collections.abc.Callable", "typing_extensions.Callable"})
_AWAITABLE = frozenset({"typing.Awaitable", "collections.abc.Awaitable"})
_COROUTINE = frozenset({"typing.Coroutine", "collections.abc.Coroutine"})
type Resolver = Callable[[ast.AST], SymbolRef]
type Lookup = Callable[[str], BindingState | None]


@dataclass(frozen=True, slots=True)
class ValueShape:
    """Evidence for a receiver, separately from values obtained by indexing or iteration."""

    target: TypeTarget | None = None
    non_null: ValueShape | None = None
    element: ValueShape | None = None
    iteration: ValueShape | None = None
    positions: tuple[ValueShape, ...] = ()
    mapping: bool = False
    literal: bool = False
    stored: TypeTarget | None = None
    manager: tuple[bool, ValueShape] | None = None
    factory: tuple[bool, ValueShape] | None = None
    opaque_factory: bool = False
    called: tuple[bool, ValueShape] | None = None
    awaited: ValueShape | None = None

    def indexed(self, key: ast.expr) -> ValueShape | None:
        if isinstance(key, ast.Slice):
            return (
                self
                if not self.positions and not self.mapping and self.element is not None
                else None
            )
        if self.positions:
            negative = isinstance(key, ast.UnaryOp) and isinstance(key.op, ast.USub)
            index = key.operand if negative and isinstance(key, ast.UnaryOp) else key
            if isinstance(index, ast.Constant) and isinstance(index.value, int):
                offset = -index.value if negative else index.value
                if -len(self.positions) <= offset < len(self.positions):
                    return self.positions[offset]
                return None
        return self.element


_UNKNOWN = ValueShape()


def _union(shapes: list[ValueShape], nullable: bool) -> ValueShape:
    if not shapes:
        return _UNKNOWN
    first = shapes[0]
    if all(shape == first for shape in shapes[1:]):
        shape = first
    else:
        shape = ValueShape(join_types([s.target for s in shapes]))
    if nullable and shape != _UNKNOWN:
        called = None
        if shape.called:
            mode, item = shape.called
            called = mode, ValueShape(join_types([item.target, None]))
        return ValueShape(join_types([shape.target, None]), non_null=shape, called=called)
    return shape


def _symbol(node: ast.expr, resolve: Resolver, binding: Lookup) -> TypeTarget | None:
    if isinstance(node, ast.Name):
        state = binding(node.id)
        if state is not None and state.alias_target is not None:
            return state.alias_target
    elif not isinstance(node, ast.Attribute):
        return None
    ref = resolve(node)
    return ref.symbol if ref.state is ResolutionState.RESOLVED else ref.candidates or None


def _named_shape(
    node: ast.Name | ast.Attribute,
    resolve: Resolver,
    binding: Lookup,
    alias: Callable[[BindingState], ValueShape | None] | None,
) -> ValueShape:
    if isinstance(node, ast.Name) and alias is not None:
        state = binding(node.id)
        if state and (aliased := alias(state)) is not None:
            return aliased
    symbol = _symbol(node, resolve, binding)
    return ValueShape(collection_type(symbol) if isinstance(symbol, SymbolId) else symbol)


def _union_arguments(args: list[ast.expr], shape: Callable[[ast.expr], ValueShape]) -> ValueShape:
    present = [arg for arg in args if not (isinstance(arg, ast.Constant) and arg.value is None)]
    return _union([shape(arg) for arg in present], len(args) != len(present))


def _collection_shape(
    wrapper: SymbolId, args: list[ast.expr], shape: Callable[[ast.expr], ValueShape]
) -> ValueShape:
    name = wrapper.value
    if name in _SEQUENCE and len(args) == 1:
        element = shape(args[0])
        return ValueShape(collection_type(wrapper), element=element, iteration=element)
    if name in _MAPPING and len(args) == 2:
        return ValueShape(
            collection_type(wrapper),
            element=shape(args[1]),
            iteration=shape(args[0]),
            mapping=True,
        )
    if name in _ITERABLE and len(args) == 1:
        return ValueShape(collection_type(wrapper), iteration=shape(args[0]))
    if name in _TUPLE and args:
        if len(args) == 2 and isinstance(args[1], ast.Constant) and args[1].value is Ellipsis:
            element = shape(args[0])
            return ValueShape(collection_type(wrapper), element=element, iteration=element)
        values = [shape(arg) for arg in args]
        element = _union(values, False)
        return ValueShape(
            collection_type(wrapper),
            element=element,
            iteration=element,
            positions=tuple(values),
        )
    return _UNKNOWN


def _row_annotation(row: ast.expr) -> bool:
    """Require a type argument, while leaving the actual row type opaque."""
    if isinstance(row, ast.Constant) and isinstance(row.value, str):
        parsed = _forward_expression(row.value)
        if parsed is None:
            return False
        row = parsed
    if isinstance(row, ast.BinOp):
        return isinstance(row.op, ast.BitOr)
    return isinstance(row, (ast.Name, ast.Attribute, ast.Subscript))


def _callable_shape(params: ast.expr, result: ValueShape) -> ValueShape:
    accepts_empty = (isinstance(params, ast.List) and not params.elts) or (
        isinstance(params, ast.Constant) and params.value is Ellipsis
    )
    opaque = (
        accepts_empty
        and isinstance(result.target, SymbolId)
        and result.target.value in {"typing.Any", "typing_extensions.Any"}
    )
    item = result.awaited or result
    called = None
    if item.target and not (
        isinstance(item.target, SymbolId) and item.target.value in OPAQUE_TYPES
    ):
        called = result.awaited is not None, item
    return ValueShape(factory=result.manager, opaque_factory=opaque, called=called)


def _generic_shape(
    wrapper: SymbolId, args: list[ast.expr], shape: Callable[[ast.expr], ValueShape]
) -> ValueShape:
    name = wrapper.value
    if name in _PSYCOPG_ROW_TYPES and len(args) == 1 and _row_annotation(args[0]):
        return ValueShape(wrapper)
    if name in _ANNOTATED and len(args) >= 2:
        return shape(args[0])
    if name in _OPTIONAL and len(args) == 1:
        return _union([shape(args[0])], True)
    if name in _MANAGERS and 1 <= len(args) <= 2:
        return ValueShape(manager=(_MANAGERS[name], shape(args[0])))
    if name in _CALLABLE and len(args) == 2:
        return _callable_shape(args[0], shape(args[1]))
    if (name in _AWAITABLE and len(args) == 1) or (name in _COROUTINE and len(args) == 3):
        return ValueShape(awaited=shape(args[-1]))
    if name in _UNION and len(args) >= 2:
        return _union_arguments(args, shape)
    return _collection_shape(wrapper, args, shape)


def _forward_expression(value: str) -> ast.expr | None:
    if not value or len(value) > 1024:
        return None
    try:
        return ast.parse(value, mode="eval").body
    except (SyntaxError, ValueError, RecursionError):
        return None


def annotation_shape(
    node: ast.expr,
    resolve: Resolver,
    binding: Lookup,
    *,
    forward: bool = True,
    depth: int = 0,
    alias: Callable[[BindingState], ValueShape | None] | None = None,
) -> ValueShape:
    if depth > 32:
        return _UNKNOWN
    if isinstance(node, ast.Constant) and forward and isinstance(node.value, str):
        parsed = _forward_expression(node.value)
        if parsed is None:
            return _UNKNOWN
        node = parsed
        forward = False
    if isinstance(node, (ast.Name, ast.Attribute)):
        return _named_shape(node, resolve, binding, alias)

    def shape(item: ast.expr) -> ValueShape:
        return annotation_shape(
            item, resolve, binding, forward=forward, depth=depth + 1, alias=alias
        )

    if isinstance(node, ast.IfExp):
        return _union([shape(node.body), shape(node.orelse)], False)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _union_arguments([node.left, node.right], shape)
    if isinstance(node, ast.Subscript):
        wrapper = _symbol(node.value, resolve, binding)
        if isinstance(wrapper, SymbolId):
            args = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            return _generic_shape(wrapper, args, shape)
    return _UNKNOWN


def annotation_type(
    node: ast.expr,
    resolve: Resolver,
    binding: Lookup,
    *,
    forward: bool = True,
) -> TypeTarget | None:
    return annotation_shape(node, resolve, binding, forward=forward).target
