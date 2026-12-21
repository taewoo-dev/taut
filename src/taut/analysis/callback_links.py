"""Resolve direct callback invocations only after receiver types have been linked."""

from __future__ import annotations

from dataclasses import replace

from taut.analysis.contracts import ModuleAnalysisResult
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import FactId, SymbolId


def _choose(original: SymbolRef, supplied: tuple[SymbolRef, ...], uncertain: bool) -> SymbolRef:
    methods: set[SymbolId] = set()
    for ref in supplied:
        if ref.symbol is not None:
            methods.add(ref.symbol)
        else:
            uncertain = True
            methods.update(ref.candidates)
    if not methods:
        return original
    if len(methods) == 1 and not uncertain:
        return replace(original, symbol=next(iter(methods)), state=ResolutionState.RESOLVED)
    state = ResolutionState.AMBIGUOUS if len(methods) > 1 else ResolutionState.CONDITIONAL
    return replace(original, state=state, symbol=None, candidates=tuple(sorted(methods)))


def integrate_callbacks(item: ModuleAnalysisResult) -> ModuleAnalysisResult:
    if not item.type_links.callback_sites:
        return item
    facts = item.facts
    references = {reference.id: reference.ref for reference in facts.references}
    originals = {call.id: call.ref for call in facts.calls}
    replacements: dict[FactId, SymbolRef] = {}
    for key, sources, uncertain in item.type_links.callback_sites:
        supplied = tuple(references[source] for source in sources)
        replacements[key] = _choose(originals[key], supplied, uncertain)
    # The name's lexical binding remains the parameter. Keep occurrence and
    # binding IDs stable while its actual invocation acquires the method identity.
    updated_refs = {
        ref.id: replacements[parent]
        for ref in facts.references
        if (parent := ref.context.parent_fact_id) is not None
        and parent in replacements
        and ref.ref == originals[parent]
    }
    return replace(
        item,
        facts=replace(
            facts,
            calls=tuple(
                replace(call, ref=replacements[call.id]) if call.id in replacements else call
                for call in facts.calls
            ),
            references=tuple(
                replace(ref, ref=updated_refs[ref.id]) if ref.id in updated_refs else ref
                for ref in facts.references
            ),
        ),
        relations=replace(
            item.relations,
            use_edges=tuple(
                replace(use, ref=updated_refs[use.occurrence_id])
                if use.occurrence_id in updated_refs
                else use
                for use in item.relations.use_edges
            ),
        ),
    )
