"""Keep the declaring receiver of a stored member separate from its local name."""

from __future__ import annotations

from collections.abc import Iterable

from taut.analysis.contracts import ModuleTypeLinks, TypeTarget, type_candidates
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import FactId, ModuleId, SymbolId
from taut.domain.provenance import Provenance


def method_reference(
    target: TypeTarget, name: str, provenance: Provenance
) -> tuple[TypeTarget, SymbolRef]:
    if isinstance(target, SymbolId):
        owner = SymbolId(target.value.rpartition(".")[0])
        return owner, SymbolRef(name, ResolutionState.RESOLVED, target, (), provenance)
    owners = tuple(sorted({SymbolId(method.value.rpartition(".")[0]) for method in target}))
    state = ResolutionState.AMBIGUOUS if len(target) > 1 else ResolutionState.CONDITIONAL
    return owners, SymbolRef(name, state, None, target, provenance)


def module_type_links(
    module: ModuleId,
    exports: tuple[tuple[SymbolId, TypeTarget], ...],
    annotations: Iterable[TypeTarget | None],
    members: list[tuple[FactId, TypeTarget]],
) -> ModuleTypeLinks:
    # Local declarations were already resolved at the source occurrence.
    # A later assignment in this module must not retarget earlier members.
    foreign = {
        symbol
        for annotation in annotations
        if annotation is not None
        for symbol in type_candidates(annotation)
        if symbol.value.rpartition(".")[0] != module.value
    }
    external: list[tuple[FactId, TypeTarget]] = []
    for fact_id, owner in members:
        # A container element or a field may provide a receiver even when
        # the annotation itself is not a direct reference to its type.
        for symbol in type_candidates(owner):
            if symbol.value.rpartition(".")[0] != module.value:
                foreign.add(symbol)
        if not foreign.isdisjoint(type_candidates(owner)):
            external.append((fact_id, owner))
    return ModuleTypeLinks(exports, tuple(sorted(foreign)), tuple(external))
