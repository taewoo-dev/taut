"""Propagate candidate effects separately from proven function behavior."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from taut.analysis.semantic_model import SemanticModel
from taut.configuration.catalog import AccessPath, Effect, EffectCatalog
from taut.domain.facts import CallFact, GuardKind, SyntaxPosition
from taut.domain.ids import SymbolId
from taut.policy.function_summaries import FunctionSemanticSummary


@dataclass(frozen=True)
class CandidateEffects:
    """A possible target never establishes a definite effect, even in a cycle."""

    symbols: Mapping[SymbolId, frozenset[Effect]]
    callers: Mapping[SymbolId, frozenset[Effect]]

    def relevant(self, model: SemanticModel, call: CallFact, effects: frozenset[Effect]) -> bool:
        if call.ref.symbol is not None:
            return not effects.isdisjoint(
                self.callers.get(model.canonical_symbol(call.ref.symbol), ())
            )
        for candidate in call.ref.candidates:
            target = model.canonical_symbol(candidate)
            if not effects.isdisjoint(self.symbols.get(target, ())) or not effects.isdisjoint(
                self.callers.get(target, ())
            ):
                return True
        return False


def _possible(
    symbol: SymbolId, catalog: EffectCatalog, summaries: Mapping[SymbolId, FunctionSemanticSummary]
) -> frozenset[Effect]:
    entry = catalog.entries.get(symbol)
    if entry is not None:
        # Approval exempts blocking I/O, but an external operation still
        # participates in the transaction-scope rule.
        return (
            entry.effects
            if entry.access_path is AccessPath.DIRECT
            else entry.effects & frozenset({Effect.EXTERNAL_CALL})
        )
    summary = summaries.get(symbol)
    if not summary:
        return frozenset()
    direct = (
        e
        for e, path in summary.effect_access.items()
        if path is AccessPath.DIRECT or e is Effect.EXTERNAL_CALL
    )
    return summary.uncertain_effects.union(direct)


def _propagate(
    possible: dict[SymbolId, set[Effect]], reverse: dict[SymbolId, set[SymbolId]]
) -> None:
    queue = deque(possible)
    while queue:
        target = queue.popleft()
        for parent in reverse.get(target, ()):
            if not possible[target].issubset(possible[parent]):
                possible[parent].update(possible[target])
                queue.append(parent)


def _runtime_calls(model: SemanticModel) -> Iterator[CallFact]:
    for module_id in model.modules():
        for call in model.calls_in(module_id):
            if (
                call.context.guard is not GuardKind.TYPE_CHECKING_ONLY
                and call.context.position is not SyntaxPosition.ANNOTATION
            ):
                yield call


def candidate_effects(
    model: SemanticModel,
    catalog: EffectCatalog,
    summaries: Mapping[SymbolId, FunctionSemanticSummary],
) -> CandidateEffects:
    """Seed ambiguous edges, then follow both known and possible callers backwards."""
    targets: dict[SymbolId, frozenset[Effect]] = {}
    reverse: dict[SymbolId, set[SymbolId]] = defaultdict(set)
    possible: dict[SymbolId, set[Effect]] = defaultdict(set)
    for call in _runtime_calls(model):
        # A catalog entry defines the effect at the boundary of its implementation.
        owner = call.enclosing_symbol
        if owner in catalog.entries:
            owner = None
        if call.ref.symbol is not None:
            called = model.canonical_symbol(call.ref.symbol)
            if owner and called in summaries and called not in catalog.entries:
                reverse[called].add(owner)
        for candidate in call.ref.candidates:
            target = model.canonical_symbol(candidate)
            if target not in targets:
                targets[target] = _possible(target, catalog, summaries)
            if owner and targets[target]:
                possible[owner].update(targets[target])
            if owner and target in summaries and target not in catalog.entries:
                reverse[target].add(owner)
    _propagate(possible, reverse)
    return CandidateEffects(targets, {s: frozenset(v) for s, v in possible.items()})
