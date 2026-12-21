"""Export callable declarations separately from callable values and their implementations."""

from __future__ import annotations

from collections.abc import Iterator

from taut.analysis.contracts import TypeTarget
from taut.analysis.python.receiver_flow import ReceiverFlow
from taut.analysis.python.scope_flow import BindingState
from taut.analysis.python.type_annotations import ValueShape
from taut.domain.ids import ModuleId, SymbolId


def callable_declarations(
    module: ModuleId, bindings: dict[str, BindingState], values: ReceiverFlow
) -> Iterator[tuple[SymbolId, ValueShape]]:
    for (owner, name), shape in values.fields.items():
        if shape.factory or shape.called:
            yield SymbolId(f"{owner.value}.{name}"), shape
    if values.alias_shapes:
        for name, state in bindings.items():
            alias = values.alias(state)
            if alias and (alias.called or alias.factory):
                yield SymbolId(f"{module.value}.{name}"), alias


def callable_returns(
    declarations: tuple[tuple[SymbolId, ValueShape], ...],
) -> Iterator[tuple[SymbolId, bool, TypeTarget]]:
    for symbol, shape in declarations:
        if shape.called:
            mode, result = shape.called
            if result.target:
                yield symbol, mode, result.target
