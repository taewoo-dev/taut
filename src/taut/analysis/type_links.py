"""Link annotated receivers against exports without mutating cached module results."""

from __future__ import annotations

from dataclasses import dataclass, replace

from taut.analysis.callback_links import integrate_callbacks
from taut.analysis.contracts import ModuleAnalysisResult, TypeTarget, type_candidates
from taut.analysis.instance_dispatch import InstanceDispatch
from taut.analysis.python.known_types import supports_member
from taut.analysis.receiver_paths import ReceiverContracts
from taut.domain.facts import CallFact, FunctionFact, FunctionParameter, ResolutionState, SymbolRef
from taut.domain.ids import FactId, ModuleId, SymbolId


@dataclass(frozen=True)
class _Linked:
    raw: ModuleAnalysisResult
    aliases: dict[SymbolId, TypeTarget]
    results: dict[FactId, TypeTarget]
    result: ModuleAnalysisResult


def _alternatives(
    candidates: tuple[SymbolId, ...], exports: dict[SymbolId, TypeTarget]
) -> tuple[SymbolId, ...]:
    """Expand re-exports on either side of a branch, including cyclic imports."""
    pending = list(candidates)
    seen: set[SymbolId] = set()
    leaves: set[SymbolId] = set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        successor = exports.get(current)
        if successor is None:
            leaves.add(current)
        else:
            choices = type_candidates(successor)
            if current in choices:
                leaves.add(current)
            pending.extend(choices)
    return tuple(sorted(leaves)) or candidates


class TypeLinker:
    """Resolve only aliases used as annotations, keeping one revision for edit reuse."""

    def __init__(self) -> None:
        self._previous: dict[ModuleId, _Linked] = {}

    def link(self, results: tuple[ModuleAnalysisResult, ...]) -> tuple[ModuleAnalysisResult, ...]:
        exports = dict(pair for item in results for pair in item.type_links.exports)
        resolved: dict[SymbolId, TypeTarget | None] = {}

        def canonical(symbol: SymbolId) -> TypeTarget | None:
            path: set[SymbolId] = set()
            target: TypeTarget | None
            while symbol in exports:
                if symbol in resolved or symbol in path:
                    target = resolved.get(symbol)
                    break
                path.add(symbol)
                successor = exports[symbol]
                if isinstance(successor, tuple):
                    target = _alternatives(successor, exports)
                    break
                symbol = successor
            else:
                target = symbol
            for step in path:
                resolved[step] = target
            return target

        receivers = ReceiverContracts(results, canonical)
        dispatch = InstanceDispatch(results, canonical)
        current: dict[ModuleId, _Linked] = {}
        linked: list[ModuleAnalysisResult] = []
        for item in results:
            aliases = {
                symbol: target
                for symbol in item.type_links.annotations
                if symbol in exports and (target := canonical(symbol)) is not None
            }
            resolved_results = {
                key: owner
                for key, path in item.type_links.receiver_members
                if (owner := receivers.resolve(path)) is not None
            }
            for key, owner, name in item.type_links.instance_methods:
                resolved_results[key] = dispatch.receiver(owner, name)
            if not aliases and not resolved_results and not item.type_links.callback_sites:
                linked.append(item)
                continue
            module = item.facts.module.id
            prior = self._previous.get(module)
            if (
                prior is None
                or prior.raw is not item
                or prior.aliases != aliases
                or prior.results != resolved_results
            ):
                updated = (
                    _link(item, aliases, resolved_results) if aliases or resolved_results else item
                )
                if item.type_links.callback_sites:
                    updated = integrate_callbacks(updated)
                prior = _Linked(item, aliases, resolved_results, updated)
            current[module] = prior
            linked.append(prior.result)
        self._previous = current
        return tuple(linked)


def _member(owner: TypeTarget, method: str) -> TypeTarget:
    if isinstance(owner, SymbolId):
        return SymbolId(f"{owner.value}.{method}") if supports_member(owner, method) else ()
    return tuple(
        SymbolId(f"{item.value}.{method}") for item in owner if supports_member(item, method)
    )


def _linked_candidates(
    candidates: tuple[SymbolId, ...], aliases: dict[SymbolId, TypeTarget]
) -> tuple[SymbolId, ...]:
    # A stored callable can hold s.rollback on one branch and audit.commit
    # on another. Expand each pair without creating a cross product.
    methods: set[SymbolId] = set()
    for candidate in candidates:
        parent, _, method = candidate.value.rpartition(".")
        owner = SymbolId(parent)
        methods.update(type_candidates(_member(aliases.get(owner, owner), method)))
    return tuple(sorted(methods))


def _link(
    item: ModuleAnalysisResult,
    aliases: dict[SymbolId, TypeTarget],
    results: dict[FactId, TypeTarget],
) -> ModuleAnalysisResult:
    owners = dict(results)
    stored = {
        key: path.bound_member
        for key, path in item.type_links.receiver_members
        if path.bound_member is not None
    }
    stored.update((key, name) for key, _, name in item.type_links.instance_methods)
    for key, target in item.type_links.members:
        if isinstance(target, SymbolId):
            if target in aliases:
                owners[key] = aliases[target]
        elif any(symbol in aliases for symbol in target):
            owners[key] = _alternatives(target, aliases)

    def linked_ref(key: FactId, ref: SymbolRef) -> SymbolRef:
        if key in results:
            target = _member(results[key], stored.get(key) or ref.written_name.rsplit(".", 1)[-1])
        elif ref.candidates:
            target = _linked_candidates(ref.candidates, aliases)
        else:
            assert ref.symbol is not None
            target = _member(owners[key], ref.symbol.value.rsplit(".", 1)[-1])
        if isinstance(target, tuple):
            if not target:
                return replace(ref, state=ResolutionState.UNRESOLVED, symbol=None, candidates=())
            state = ResolutionState.AMBIGUOUS if len(target) > 1 else ResolutionState.CONDITIONAL
            return replace(ref, state=state, symbol=None, candidates=target)
        return replace(ref, state=ResolutionState.RESOLVED, symbol=target, candidates=())

    def linked_call(call: CallFact) -> CallFact:
        ref = linked_ref(call.id, call.ref) if call.id in owners else call.ref
        contexts = tuple(replacements.get(ctx, ctx) for ctx in call.enclosing_contexts)
        if ref is call.ref and contexts == call.enclosing_contexts:
            return call
        return replace(call, ref=ref, enclosing_contexts=contexts)

    def parameter(arg: FunctionParameter) -> FunctionParameter:
        annotation = arg.annotation
        if annotation is None or not any(s in aliases for s in annotation.symbols):
            return arg
        symbols = set(annotation.symbols)
        for symbol in annotation.symbols:
            target = aliases.get(symbol)
            if isinstance(target, SymbolId):
                symbols.add(target)
        return replace(arg, annotation=replace(annotation, symbols=tuple(sorted(symbols))))

    def function(fn: FunctionFact) -> FunctionFact:
        args = tuple(map(parameter, fn.parameters))
        return replace(fn, parameters=args) if args != fn.parameters else fn

    facts = item.facts
    # Reuse the same source occurrence in calls nested under `with s.begin()`.
    # Provenance is part of the key, even after a module cache round trip.
    replacements = {
        ref.ref: linked_ref(ref.id, ref.ref) for ref in facts.references if ref.id in owners
    }
    references = tuple(
        replace(ref, ref=replacements[ref.ref]) if ref.id in owners else ref
        for ref in facts.references
    )
    calls = tuple(map(linked_call, facts.calls))
    uses = tuple(
        replace(use, ref=linked_ref(use.occurrence_id, use.ref))
        if use.occurrence_id in owners
        else use
        for use in item.relations.use_edges
    )
    # Fact IDs identify source occurrences. Retain them across imported type
    # changes, including in the binding edges that refer to those occurrences.
    return replace(
        item,
        facts=replace(
            facts,
            calls=calls,
            references=references,
            functions=tuple(map(function, facts.functions)),
        ),
        relations=replace(item.relations, use_edges=uses),
    )
