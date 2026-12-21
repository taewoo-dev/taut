from __future__ import annotations

from typing import Protocol

from taut.analysis.contracts import (
    AnalysisRequest,
    LanguageAdapter,
    ModuleAnalysisResult,
    SourceInput,
)
from taut.analysis.type_links import TypeLinker
from taut.domain.ids import ModuleId
from taut.domain.snapshot import AnalysisSnapshot
from taut.incremental.changes import ChangeSet, ImpactGraph
from taut.incremental.project_assembly import ProjectAssemblyState


class ModuleResultCache(Protocol):
    def get_many(
        self, sources: tuple[SourceInput, ...]
    ) -> tuple[ModuleAnalysisResult | None, ...]: ...

    def put_many(self, entries: tuple[tuple[SourceInput, ModuleAnalysisResult], ...]) -> None: ...


class IncrementalProjectAnalyzer:
    def __init__(self, adapter: LanguageAdapter) -> None:
        self._adapter = adapter
        self._type_linker = TypeLinker()
        self._results: dict[ModuleId, ModuleAnalysisResult] = {}
        self._sources: tuple[SourceInput, ...] = ()
        self._request_identity: tuple[object, ...] | None = None
        self._snapshot: AnalysisSnapshot | None = None
        self.assembly_state: ProjectAssemblyState | None = None
        self.reparsed_modules = 0
        self.total_reparsed_modules = 0
        self.last_changes = ChangeSet(frozenset(), frozenset(), frozenset())
        self.last_impact = ImpactGraph(frozenset())

    def analyze(
        self,
        request: AnalysisRequest,
        *,
        workers: int = 1,
        module_cache: ModuleResultCache | None = None,
    ) -> AnalysisSnapshot:
        if workers < 1:
            raise ValueError("analysis workers must be positive")
        identity = (
            request.project_root.value.resolve(),
            request.resolver,
            tuple(request.adapter_versions.items()),
            request.language,
        )
        changes = ChangeSet.compare(self._sources, request.sources)
        reusable = self._request_identity == identity and bool(self._results)
        if not reusable:
            old_modules = frozenset(source.module_id for source in self._sources)
            new_modules = frozenset(source.module_id for source in request.sources)
            changes = ChangeSet(
                new_modules - old_modules, new_modules & old_modules, old_modules - new_modules
            )
        if reusable and not changes.touched and self._snapshot is not None:
            self.last_changes = changes
            self._sources = request.sources
            self.reparsed_modules = 0
            self.last_impact = ImpactGraph(frozenset())
            return self._snapshot
        staged, reparsed = self._stage_modules(request, changes, reusable, workers, module_cache)
        linked = self._type_linker.link(
            tuple(staged[source.module_id] for source in request.sources)
        )
        if reusable and self._snapshot is not None:
            # An imported type can change a caller's own facts without editing
            # its source, even through a TYPE_CHECKING-only import.
            prior = self._snapshot.modules
            relinked = frozenset(
                item.facts.module.id
                for item in linked
                if item.facts.module.id in prior and prior[item.facts.module.id] is not item.facts
            )
            changes = ChangeSet(changes.added, changes.changed | relinked, changes.removed)
        assembled = ProjectAssemblyState.build(
            request,
            linked,
            self.assembly_state if reusable else None,
        )
        if reusable and self.assembly_state is not None:
            prior_assembly = self.assembly_state
            impact = ImpactGraph.from_indexes(
                changes,
                prior_assembly.snapshot.project,
                assembled.snapshot.project,
                candidate_dependencies=(
                    prior_assembly.candidate_dependencies | assembled.candidate_dependencies
                ),
            )
        else:
            impact = ImpactGraph(changes.touched)

        # Publish only after linking and assembly succeed. A retry may revert
        # the failed edit and change an entirely different module instead.
        self._results = staged
        self._sources = request.sources
        self._request_identity = identity
        self.assembly_state = assembled
        self._snapshot = assembled.snapshot
        self.last_changes = changes
        self.last_impact = impact
        self.reparsed_modules = reparsed
        self.total_reparsed_modules += reparsed
        return self._snapshot

    def _stage_modules(
        self,
        request: AnalysisRequest,
        changes: ChangeSet,
        reusable: bool,
        workers: int,
        module_cache: ModuleResultCache | None,
    ) -> tuple[dict[ModuleId, ModuleAnalysisResult], int]:
        """Collect unlinked module results without mutating the published revision."""
        current = {source.module_id: source for source in request.sources}
        staged = (
            {module: result for module, result in self._results.items() if module in current}
            if reusable
            else {}
        )
        candidates = tuple(
            current[module] for module in sorted(changes.touched) if module in current
        )
        cached_results = (
            module_cache.get_many(candidates)
            if module_cache is not None
            else (None,) * len(candidates)
        )
        pending_items: list[SourceInput] = []
        for source, cached in zip(candidates, cached_results, strict=True):
            if cached is None or cached.facts.module.id != source.module_id:
                pending_items.append(source)
            else:
                staged[source.module_id] = cached
        pending = tuple(pending_items)
        fresh = self._adapter.analyze_modules(pending, request.resolver, workers)
        staged.update(zip((source.module_id for source in pending), fresh, strict=True))
        if module_cache is not None:
            module_cache.put_many(tuple(zip(pending, fresh, strict=True)))
        return staged, len(fresh)
