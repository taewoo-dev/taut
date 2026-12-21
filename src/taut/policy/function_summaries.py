from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from itertools import chain
from typing import Protocol

from taut.analysis.graph import components_in_dependency_order
from taut.analysis.semantic_model import SemanticModel
from taut.configuration.catalog import AccessPath, Effect, EffectResolution, EffectResolutionState
from taut.configuration.effective_policy import EffectivePolicy
from taut.domain.facts import CallFact, FunctionFact, ResolutionState
from taut.domain.frozen import FrozenMap
from taut.domain.ids import ModuleId, SymbolId


@dataclass(frozen=True)
class FunctionSemanticSummary:
    """Project-owned function behavior derived from its reachable call graph."""

    effect_access: FrozenMap[Effect, AccessPath] = field(
        default_factory=lambda: FrozenMap[Effect, AccessPath]()
    )
    session_providers: frozenset[SymbolId] = frozenset()
    bulk_mapping_operations: frozenset[str] = frozenset()
    uncertain_effects: frozenset[Effect] = frozenset()

    @property
    def effects(self) -> frozenset[Effect]:
        return frozenset(self.effect_access)


@dataclass(frozen=True)
class FunctionSummaryState:
    summaries: FrozenMap[SymbolId, FunctionSemanticSummary]
    direct: Mapping[SymbolId, FunctionSemanticSummary]
    graph: Mapping[SymbolId, tuple[SymbolId, ...]]
    modules: FrozenMap[SymbolId, ModuleId]
    reused_functions: int
    recomputed_functions: int
    evaluated_calls: int
    reused_components: int
    recomputed_components: int
    native_handle: object | None = field(default=None, repr=False, compare=False)
    native_modules: frozenset[ModuleId] = field(default=frozenset(), repr=False, compare=False)
    native_timings: tuple[float, ...] = field(default=(), repr=False, compare=False)


class FunctionSummaryContext(Protocol):
    @property
    def model(self) -> SemanticModel: ...

    @property
    def policy(self) -> EffectivePolicy: ...

    def effect_of(self, call: CallFact) -> EffectResolution: ...

    def callback_effects(self, call: CallFact) -> frozenset[Effect]: ...

    def synchronous_callback_effects(self, call: CallFact) -> frozenset[Effect]: ...

    def matching_symbol(
        self, symbol: SymbolId | None, candidates: frozenset[SymbolId]
    ) -> SymbolId | None: ...


def build_function_semantic_summaries(
    context: FunctionSummaryContext,
) -> FrozenMap[SymbolId, FunctionSemanticSummary]:
    return build_function_summary_state(context).summaries


def build_function_summary_state(
    context: FunctionSummaryContext,
    prior: FunctionSummaryState | None = None,
    invalidated_modules: frozenset[ModuleId] | None = None,
) -> FunctionSummaryState:
    """Compute deterministic transitive summaries from the owned call graph.

    The context is intentionally structural here to avoid a runtime import cycle with
    ``PolicyContext``.  Its required surface is covered by policy-context tests.
    """
    model = context.model
    module_ids = model.modules()
    current_modules = frozenset(module_ids)
    invalidated = current_modules if invalidated_modules is None else invalidated_modules
    functions: dict[SymbolId, FunctionFact] = {}
    calls_by_owner: dict[tuple[ModuleId, SymbolId], list[CallFact]] = {}
    modules: dict[SymbolId, ModuleId] = {}
    graph: dict[SymbolId, frozenset[SymbolId]] = {}
    direct: dict[SymbolId, FunctionSemanticSummary] = {}
    summary_values: dict[FunctionSemanticSummary, FunctionSemanticSummary] = {}

    def canonical_summary(summary: FunctionSemanticSummary) -> FunctionSemanticSummary:
        # Full immutable values, including uncertainty and access paths, define equality.
        # The pool belongs to this build and does not retain previous revisions globally.
        return summary_values.setdefault(summary, summary)

    reused_functions = 0
    if prior is not None:
        for symbol, module_id in prior.modules.items():
            if module_id in current_modules and module_id not in invalidated:
                modules[symbol] = module_id
                direct[symbol] = canonical_summary(prior.direct[symbol])
                graph[symbol] = frozenset(prior.graph[symbol])
                reused_functions += 1

    for module_id in module_ids:
        if prior is not None and module_id not in invalidated:
            continue
        module = model.module(module_id)
        for function in module.functions:
            symbol = model.canonical_symbol(function.symbol_id)
            functions[symbol] = function
            modules[symbol] = module_id
        for call in module.calls:
            if call.enclosing_symbol is not None:
                calls_by_owner.setdefault((module_id, call.enclosing_symbol), []).append(call)
    all_symbols = frozenset(modules)
    graph = {
        symbol: frozenset(callee for callee in callees if callee in all_symbols)
        for symbol, callees in graph.items()
    }
    evaluated_calls = 0
    for symbol in sorted(functions):
        module_id = modules[symbol]
        effect_access: dict[Effect, AccessPath] = {}
        providers: set[SymbolId] = set()
        uncertain_effects: set[Effect] = set()
        bulk_operations: set[str] = set()
        owned_callees: set[SymbolId] = set()
        function = functions[symbol]
        for call in calls_by_owner.get((module_id, function.symbol_id), ()):
            evaluated_calls += 1
            synchronous = context.synchronous_callback_effects(call)
            uncertain_effects.update(context.callback_effects(call) - synchronous)
            for effect in synchronous:
                _merge_access(effect_access, effect, AccessPath.DIRECT)
            resolution = context.effect_of(call)
            if resolution.state is EffectResolutionState.MATCHED:
                assert resolution.access_path is not None
                for effect in resolution.effects:
                    _merge_access(effect_access, effect, resolution.access_path)

            called = (
                model.canonical_symbol(call.ref.symbol)
                if call.ref.state is ResolutionState.RESOLVED and call.ref.symbol is not None
                else None
            )
            if called is not None:
                provider = context.matching_symbol(
                    called,
                    context.policy.transaction_session_providers,
                )
                if provider is not None:
                    providers.add(model.canonical_symbol(provider))
                if called in all_symbols:
                    owned_callees.add(called)

            operation = _bulk_mapping_operation(call.ref.symbol, call.ref.written_name)
            if operation is not None:
                bulk_operations.add(operation)

        graph[symbol] = frozenset(owned_callees)
        direct[symbol] = canonical_summary(
            FunctionSemanticSummary(
                FrozenMap(sorted(effect_access.items(), key=lambda item: item[0].value)),
                frozenset(providers),
                frozenset(bulk_operations),
                frozenset(uncertain_effects),
            )
        )

    changed_symbols = set(functions)
    if prior is not None:
        changed_symbols = {
            symbol
            for symbol in set(graph) | set(prior.graph)
            if tuple(sorted(graph.get(symbol, frozenset()))) != prior.graph.get(symbol, ())
            or direct.get(symbol) != prior.direct.get(symbol)
        }
        if not changed_symbols and set(modules) == set(prior.summaries):
            return FunctionSummaryState(
                prior.summaries,
                FrozenMap(sorted(direct.items())),
                FrozenMap(
                    (symbol, tuple(sorted(callees))) for symbol, callees in sorted(graph.items())
                ),
                FrozenMap(sorted(modules.items())),
                reused_functions,
                len(functions),
                evaluated_calls,
                prior.reused_components + prior.recomputed_components,
                0,
            )

    affected_symbols = set(functions)
    if prior is not None:
        reverse_symbols: dict[SymbolId, set[SymbolId]] = {}
        for caller_symbol, called_symbols in chain(prior.graph.items(), graph.items()):
            for called_symbol in called_symbols:
                reverse_symbols.setdefault(called_symbol, set()).add(caller_symbol)
        affected_symbols = set(changed_symbols)
        pending_symbols = list(changed_symbols)
        while pending_symbols:
            changed = pending_symbols.pop()
            for caller in reverse_symbols.get(changed, ()):
                if caller not in affected_symbols:
                    affected_symbols.add(caller)
                    pending_symbols.append(caller)

    # Tarjan emits callees first. Propagate summaries directly instead of
    # building a second component graph and topologically sorting it again.
    summaries: dict[SymbolId, FunctionSemanticSummary] = {}
    reused_components = 0
    recomputed_components = 0
    for component in components_in_dependency_order(graph):
        reusable = (
            prior is not None
            and affected_symbols.isdisjoint(component)
            and all(symbol in prior.summaries for symbol in component)
        )
        if reusable:
            assert prior is not None
            summary = prior.summaries[component[0]]
            reused_components += 1
        else:
            summary = direct[component[0]]
            for symbol in component[1:]:
                summary = _merge_summary(summary, direct[symbol])
            dependencies = {
                callee for symbol in component for callee in graph[symbol] if callee in summaries
            }
            for callee in sorted(dependencies):
                summary = _merge_summary(summary, summaries[callee])
            recomputed_components += 1
        shared = canonical_summary(summary)
        for symbol in component:
            summaries[symbol] = shared

    return FunctionSummaryState(
        FrozenMap(sorted(summaries.items())),
        FrozenMap(sorted(direct.items())),
        FrozenMap((symbol, tuple(sorted(callees))) for symbol, callees in sorted(graph.items())),
        FrozenMap(sorted(modules.items())),
        reused_functions,
        len(functions),
        evaluated_calls,
        reused_components,
        recomputed_components,
    )


def strongly_connected_components(
    graph: dict[SymbolId, frozenset[SymbolId]],
) -> tuple[tuple[SymbolId, ...], ...]:
    return tuple(sorted(components_in_dependency_order(graph)))


def _merge_summary(
    left: FunctionSemanticSummary, right: FunctionSemanticSummary
) -> FunctionSemanticSummary:
    if left is right:
        return left
    effect_access = dict(left.effect_access.items())
    for effect, access in right.effect_access.items():
        _merge_access(effect_access, effect, access)
    return FunctionSemanticSummary(
        FrozenMap(sorted(effect_access.items(), key=lambda item: item[0].value)),
        left.session_providers | right.session_providers,
        left.bulk_mapping_operations | right.bulk_mapping_operations,
        left.uncertain_effects | right.uncertain_effects,
    )


def _merge_access(values: dict[Effect, AccessPath], effect: Effect, access: AccessPath) -> None:
    previous = values.get(effect)
    if previous is None or access is AccessPath.DIRECT:
        values[effect] = access


def _bulk_mapping_operation(symbol: SymbolId | None, written_name: str) -> str | None:
    operation = (symbol.value if symbol is not None else written_name).rsplit(".", maxsplit=1)[-1]
    return (
        operation
        if operation in {"asdict", "dict", "model_dump", "model_validate", "vars"}
        else None
    )
