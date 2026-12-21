from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from types import MappingProxyType

from taut.analysis.framework_operations import DatabaseOperationIndex
from taut.analysis.semantic_model import SemanticModel
from taut.configuration.catalog import (
    AccessPath,
    CatalogEntry,
    Effect,
    EffectCatalog,
    EffectResolution,
    EffectResolutionState,
    EffectResolver,
)
from taut.configuration.effective_policy import EffectivePolicy, PolicyApproval
from taut.configuration.manifest import ClassificationIndex, Zone
from taut.domain.database_operations import DatabaseOperation
from taut.domain.facts import CallFact, ResolutionState
from taut.domain.frozen import FrozenMap
from taut.domain.ids import FactId, ModuleId, RuleId, SymbolId
from taut.policy.atomicity_summaries import (
    AtomicitySummaryState,
    build_atomicity_summary_state,
)
from taut.policy.callback_effects import CallbackEffectIndex
from taut.policy.exception_evidence import ExceptionEvidenceCache
from taut.policy.fixture_index import FixtureIndex
from taut.policy.framework_indexes import FrameworkIndexes, router_tags_by_zone
from taut.policy.function_summaries import (
    FunctionSemanticSummary,
    FunctionSummaryState,
    build_function_summary_state,
)
from taut.policy.indexes import PolicyIndexes
from taut.policy.native_atomicity_summaries import build_native_atomicity_summary_state
from taut.policy.native_function_summaries import (
    SummaryBackend,
    build_native_function_summary_state,
)
from taut.policy.possible_effects import CandidateEffects, candidate_effects
from taut.policy.symbol_contracts import SymbolContractIndex


def _effect_resolution_cache() -> dict[FactId, EffectResolution]:
    return {}


@dataclass(frozen=True)
class PolicyContext:
    model: SemanticModel
    classification: ClassificationIndex
    effects: EffectResolver
    catalog: EffectCatalog
    policy: EffectivePolicy
    prior_function_summary_state: FunctionSummaryState | None = field(
        default=None, repr=False, compare=False
    )
    function_summary_invalidated_modules: frozenset[ModuleId] | None = field(
        default=None, repr=False, compare=False
    )
    prior_atomicity_summary_state: AtomicitySummaryState | None = field(
        default=None, repr=False, compare=False
    )
    atomicity_summary_invalidated_modules: frozenset[ModuleId] | None = field(
        default=None, repr=False, compare=False
    )
    _effect_resolution_cache: dict[FactId, EffectResolution] = field(
        default_factory=_effect_resolution_cache, init=False, repr=False, compare=False
    )

    summary_backend: SummaryBackend = field(default="python", repr=False, compare=False)

    exception_evidence_cache: ExceptionEvidenceCache = field(
        default_factory=ExceptionEvidenceCache, repr=False, compare=False
    )

    @cached_property
    def framework(self) -> FrameworkIndexes:
        return FrameworkIndexes(self.model)

    @cached_property
    def router_tags(self) -> Mapping[tuple[Zone, SymbolId], bool]:
        return router_tags_by_zone(self.indexes, self.classification)

    @cached_property
    def fixture_index(self) -> FixtureIndex:
        return FixtureIndex(self.model)

    @cached_property
    def indexes(self) -> PolicyIndexes:
        return PolicyIndexes.build(self.model, self.classification, self.policy)

    @cached_property
    def symbol_contracts(self) -> SymbolContractIndex:
        return SymbolContractIndex.build(self.model, self.classification, self.policy, self.indexes)

    @cached_property
    def effect_resolutions(self) -> Mapping[FactId, EffectResolution]:
        """Resolve all calls while retaining the lazy per-revision cache."""
        for module_id in self.model.modules():
            for call in self.model.module(module_id).calls:
                self.effect_of(call)
        return MappingProxyType(self._effect_resolution_cache)

    def effect_of(self, call: CallFact) -> EffectResolution:
        resolution = self._effect_resolution_cache.get(call.id)
        if resolution is None:
            resolution = self.effects.resolve(self._canonical_call(call), self.canonical_catalog)
            self._effect_resolution_cache[call.id] = resolution
        transaction = self.database_operations.transactions.get(call.id)
        if (
            resolution.state is EffectResolutionState.NO_MATCH
            and transaction is not None
            and transaction.confidence is ResolutionState.RESOLVED
            and transaction.operation in {"commit", "rollback"}
        ):
            effect = Effect.TX_COMMIT if transaction.operation == "commit" else Effect.TX_ROLLBACK
            return EffectResolution(
                EffectResolutionState.MATCHED,
                frozenset({effect}),
                AccessPath.DIRECT,
                None,
            )
        return resolution

    @cached_property
    def callback_index(self) -> CallbackEffectIndex:
        return CallbackEffectIndex.build(self.model)

    def callback_effects(self, call: CallFact) -> frozenset[Effect]:
        return self.callback_index.effects(call, self.model, self.canonical_catalog)

    def synchronous_callback_effects(self, call: CallFact) -> frozenset[Effect]:
        return self.callback_index.effects(call, self.model, self.canonical_catalog, definite=True)

    @cached_property
    def function_summary_state(self) -> FunctionSummaryState:
        builder = (
            build_native_function_summary_state
            if self.summary_backend == "rust"
            else build_function_summary_state
        )
        return builder(
            self,
            self.prior_function_summary_state,
            self.function_summary_invalidated_modules,
        )

    @property
    def function_summaries(self) -> Mapping[SymbolId, FunctionSemanticSummary]:
        return self.function_summary_state.summaries

    def cached_function_summary_state(self) -> FunctionSummaryState | None:
        value = self.__dict__.get("function_summary_state")
        return value if isinstance(value, FunctionSummaryState) else None

    @cached_property
    def atomicity_summary_state(self) -> AtomicitySummaryState:
        builder = (
            build_native_atomicity_summary_state
            if self.summary_backend == "rust"
            else build_atomicity_summary_state
        )
        return builder(
            self,
            self.prior_atomicity_summary_state,
            self.atomicity_summary_invalidated_modules,
        )

    def cached_atomicity_summary_state(self) -> AtomicitySummaryState | None:
        value = self.__dict__.get("atomicity_summary_state")
        return value if isinstance(value, AtomicitySummaryState) else None

    def transitive_effect_of(self, call: CallFact) -> EffectResolution:
        """Resolve configured effects or effects derived from project-owned callees."""
        direct = self.effect_of(call)
        if direct.state is not EffectResolutionState.NO_MATCH or call.ref.symbol is None:
            return direct
        callback_effects = self.synchronous_callback_effects(call)
        summary = self.function_summaries.get(self.model.canonical_symbol(call.ref.symbol))
        effects = callback_effects | (
            summary.effects if summary is not None else frozenset[Effect]()
        )
        if not effects:
            return direct
        accesses = (
            frozenset(summary.effect_access.values())
            if summary is not None
            else frozenset[AccessPath]()
        )
        if callback_effects:
            accesses = accesses | {AccessPath.DIRECT}
        access = (
            AccessPath.APPROVED_WRAPPER
            if accesses == frozenset({AccessPath.APPROVED_WRAPPER})
            else AccessPath.DIRECT
        )
        return EffectResolution(
            EffectResolutionState.MATCHED,
            effects,
            access,
            self.model.canonical_symbol(call.ref.symbol)
            if access is AccessPath.APPROVED_WRAPPER
            else None,
        )

    @cached_property
    def candidate_effects(self) -> CandidateEffects:
        return candidate_effects(self.model, self.canonical_catalog, self.function_summaries)

    def function_summary(self, symbol: SymbolId | None) -> FunctionSemanticSummary | None:
        if symbol is None:
            return None
        return self.function_summaries.get(self.model.canonical_symbol(symbol))

    @cached_property
    def database_operations(self) -> DatabaseOperationIndex:
        return DatabaseOperationIndex.build(self.model)

    def database_query(self, fact_id: FactId) -> DatabaseOperation | None:
        return self.database_operations.queries.get(fact_id)

    def _canonical_call(self, call: CallFact) -> CallFact:
        if call.ref.symbol is None:
            return call
        symbol = self.model.canonical_symbol(call.ref.symbol)
        return (
            call
            if symbol == call.ref.symbol
            else replace(call, ref=replace(call.ref, symbol=symbol))
        )

    @cached_property
    def canonical_catalog(self) -> EffectCatalog:
        entries: dict[SymbolId, CatalogEntry] = {}
        for entry in self.catalog.entries.values():
            symbol = self.model.canonical_symbol(entry.symbol)
            canonical = CatalogEntry(symbol, entry.effects, entry.access_path)
            previous = entries.get(symbol)
            if previous is not None and previous != canonical:
                raise ValueError(f"conflicting effect catalog aliases for {symbol.value}")
            entries[symbol] = canonical
        return EffectCatalog(FrozenMap(entries))

    def symbol_in(self, symbol: SymbolId | None, candidates: frozenset[SymbolId]) -> bool:
        if symbol is None:
            return False
        canonical = self.model.canonical_symbol(symbol)
        return canonical in self.indexes.canonical_set(self.model, candidates)

    def symbol_in_or_inherits(
        self, symbol: SymbolId | None, candidates: frozenset[SymbolId]
    ) -> bool:
        if symbol is None:
            return False
        wanted = self.indexes.canonical_set(self.model, candidates)
        current = self.model.canonical_symbol(symbol)
        return current in wanted or not self.indexes.class_ancestors.get(
            current, frozenset()
        ).isdisjoint(wanted)

    def matching_symbol(
        self, symbol: SymbolId | None, candidates: tuple[SymbolId, ...] | frozenset[SymbolId]
    ) -> SymbolId | None:
        if symbol is None:
            return None
        canonical = self.model.canonical_symbol(symbol)
        return next(
            (
                candidate
                for candidate, expected, prefix in self.indexes.candidate_matchers(
                    self.model, candidates
                )
                if canonical == expected or canonical.value.startswith(prefix)
            ),
            None,
        )

    def approval_for(
        self,
        rule_id: RuleId,
        symbol: SymbolId,
        module_id: ModuleId,
        *,
        target: str | None = None,
        kind: str | None = None,
    ) -> PolicyApproval | None:
        zone = self.classification.get(module_id).zone
        canonical = self.model.canonical_symbol(symbol)
        return next(
            (
                approval
                for approval in self.policy.approvals
                if approval.rule_id == rule_id
                and self.model.canonical_symbol(approval.symbol) == canonical
                and zone in approval.zones
                and (kind is None or approval.kind == kind)
                and (approval.target is None or approval.target == target)
            ),
            None,
        )
