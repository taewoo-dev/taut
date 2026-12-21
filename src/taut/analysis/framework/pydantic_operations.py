"""Resolver-backed Pydantic construction and member operation extraction."""

from __future__ import annotations

from taut.analysis.framework.pydantic_facts import PydanticOperationFact
from taut.domain.facts import CallFact, ResolutionState, SymbolRef
from taut.domain.ids import SymbolId
from taut.domain.snapshot import AnalysisSnapshot

_OPERATIONS = frozenset(
    {"model_validate", "parse_obj", "from_orm", "model_construct", "model_dump", "dict"}
)


def extract_operations(
    snapshot: AnalysisSnapshot, calls: tuple[CallFact, ...], models: set[SymbolId]
) -> tuple[PydanticOperationFact, ...]:
    result: list[PydanticOperationFact] = []
    models_by_value = {model.value: model for model in models}
    for call in calls:
        operation = call.ref.written_name.rsplit(".", 1)[-1]
        refs = call.ref.candidates + ((call.ref.symbol,) if call.ref.symbol else ())
        constructors = models.intersection(refs)
        if constructors:
            operation = "construct"
            receiver = call.ref.written_name
            selected = tuple(sorted(constructors))
        elif operation in _OPERATIONS:
            receiver = call.ref.written_name.rsplit(".", 1)[0]
            selected = tuple(
                sorted(
                    {
                        model
                        for ref in refs
                        if (model := models_by_value.get(ref.value.rpartition(".")[0])) is not None
                    }
                )
            )
        else:
            continue
        if not selected:
            continue

        # A union may contain both models and unrelated classes. Keep the full
        # alternatives on the original call, and project only model candidates
        # here. One possible model is conditional, never a definite receiver.
        state = call.ref.state
        if state is ResolutionState.AMBIGUOUS and len(selected) == 1:
            state = ResolutionState.CONDITIONAL
        resolved = state is ResolutionState.RESOLVED
        model_ref = SymbolRef(
            receiver,
            state,
            selected[0] if resolved else None,
            () if resolved else selected,
            call.ref.provenance,
        )
        result.append(
            PydanticOperationFact(
                call.module_id,
                operation,
                call,
                model_ref,
                None,
                call.arguments,
                model_ref.state,
                call.provenance,
            )
        )
    return tuple(result)
