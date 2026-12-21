from __future__ import annotations

from collections.abc import Iterable

from taut.analysis.graph import components_in_dependency_order
from taut.analysis.module_identity import resolve_internal_import
from taut.domain.facts import (
    CycleEdge,
    ExecutionPhase,
    GuardKind,
    ImportCycle,
    ImportEdge,
    ImportIntent,
    ModuleFacts,
    ProjectIndex,
    UnresolvedImport,
)
from taut.domain.frozen import FrozenMap
from taut.domain.ids import ModuleId, SymbolId


def build_project_index(modules: Iterable[ModuleFacts]) -> ProjectIndex:
    module_list = tuple(sorted(modules, key=lambda facts: facts.module.id))
    module_ids = frozenset(facts.module.id for facts in module_list)
    modules_by_name = {module_id.value: module_id for module_id in module_ids}
    internal_roots = frozenset(module_id.value.split(".")[0] for module_id in module_ids)
    runtime_imports: dict[ModuleId, set[ModuleId]] = {module_id: set() for module_id in module_ids}
    eager_imports: dict[ModuleId, set[ModuleId]] = {module_id: set() for module_id in module_ids}
    type_imports: dict[ModuleId, set[ModuleId]] = {module_id: set() for module_id in module_ids}
    deferred_imports: dict[ModuleId, set[ModuleId]] = {module_id: set() for module_id in module_ids}
    edges: list[ImportEdge] = []
    unresolved: list[UnresolvedImport] = []

    for facts in module_list:
        for import_fact in facts.imports:
            target = resolve_internal_import(
                import_fact.imported_name,
                import_fact.imported_module_name,
                modules_by_name,
            )
            if target is not None:
                edge = ImportEdge(
                    facts.module.id,
                    target,
                    import_fact.id,
                    import_fact.location,
                    import_fact.context,
                )
                edges.append(edge)
                if edge.is_type_only:
                    type_imports[facts.module.id].add(target)
                else:
                    runtime_imports[facts.module.id].add(target)
                    if edge.is_eager_runtime:
                        eager_imports[facts.module.id].add(target)
                    elif edge.is_deferred_runtime:
                        deferred_imports[facts.module.id].add(target)
                continue
            root = import_fact.imported_module_name.split(".")[0]
            possibly_internal = import_fact.relative_level > 0 or root in internal_roots
            if possibly_internal:
                unresolved.append(
                    UnresolvedImport(
                        importer=facts.module.id,
                        written_name=import_fact.imported_name,
                        location=import_fact.location,
                        reason="Could not resolve to an internal project module.",
                    )
                )

    frozen_imports = FrozenMap(
        (source, tuple(sorted(targets))) for source, targets in runtime_imports.items()
    )
    reverse: dict[ModuleId, set[ModuleId]] = {module_id: set() for module_id in module_ids}
    for source, targets in runtime_imports.items():
        for target in targets:
            reverse[target].add(source)
    frozen_reverse = FrozenMap(
        (target, tuple(sorted(sources))) for target, sources in reverse.items()
    )
    frozen_eager = FrozenMap(
        (source, tuple(sorted(targets))) for source, targets in eager_imports.items()
    )
    ordered_edges = tuple(
        sorted(
            edges,
            key=lambda edge: (
                edge.importer.value,
                edge.target.value,
                edge.location.path.value,
                edge.location.start_line,
                edge.location.start_column,
                edge.occurrence_id.value,
            ),
        )
    )
    cycles = _find_cycles(frozen_eager, ordered_edges)
    canonical_symbols = _build_canonical_symbols(module_list, modules_by_name)
    return ProjectIndex(
        imports=frozen_imports,
        imported_by=frozen_reverse,
        unresolved_imports=tuple(
            sorted(
                unresolved,
                key=lambda item: (
                    item.location.path.value,
                    item.location.start_line,
                    item.location.start_column,
                    item.written_name,
                ),
            )
        ),
        cycles=cycles,
        import_edges=ordered_edges,
        type_imports=FrozenMap(
            (source, tuple(sorted(targets))) for source, targets in type_imports.items()
        ),
        deferred_imports=FrozenMap(
            (source, tuple(sorted(targets))) for source, targets in deferred_imports.items()
        ),
        canonical_symbols=canonical_symbols,
    )


def _build_canonical_symbols(
    modules: tuple[ModuleFacts, ...],
    modules_by_name: dict[str, ModuleId],
) -> FrozenMap[SymbolId, SymbolId]:
    """Map public re-export paths to the concrete project symbol they expose."""
    known_symbols: set[SymbolId] = set()
    final_bindings: dict[tuple[ModuleId, str], tuple[tuple[int, int, str], SymbolId | None]] = {}

    def record(
        module_id: ModuleId,
        local_name: str,
        line: int,
        column: int,
        fact_id: str,
        target: SymbolId | None,
    ) -> None:
        key = (module_id, local_name)
        order = (line, column, fact_id)
        previous = final_bindings.get(key)
        if previous is None or previous[0] < order:
            final_bindings[key] = (order, target)

    for facts in modules:
        module_id = facts.module.id
        for definition in facts.definitions:
            if definition.enclosing_symbol is None:
                known_symbols.add(definition.symbol_id)
                record(
                    module_id,
                    definition.symbol_id.value.rsplit(".", 1)[-1],
                    definition.location.start_line,
                    definition.location.start_column,
                    definition.id.value,
                    None,
                )
        for field in facts.fields:
            if field.owner_symbol is None:
                known_symbols.add(field.symbol_id)
                record(
                    module_id,
                    field.name,
                    field.location.start_line,
                    field.location.start_column,
                    field.id.value,
                    None,
                )
        for binding in facts.bindings:
            if binding.lexical_owner is None:
                known_symbols.add(binding.symbol_id)
                record(
                    module_id,
                    binding.local_name,
                    binding.location.start_line,
                    binding.location.start_column,
                    binding.id.value,
                    None,
                )
        for imported in facts.imports:
            if (
                not imported.is_from
                or imported.enclosing_symbol is not None
                or imported.context.execution_phase is not ExecutionPhase.MODULE_INIT
                or imported.context.guard is not GuardKind.UNCONDITIONAL
                or imported.intent is not ImportIntent.NORMAL
                or imported.imported_module_name not in modules_by_name
                or imported.imported_name in modules_by_name
            ):
                continue
            local_name = imported.alias or imported.imported_name.rsplit(".", 1)[-1]
            record(
                module_id,
                local_name,
                imported.location.start_line,
                imported.location.start_column,
                imported.id.value,
                SymbolId(imported.imported_name),
            )

    alias_targets = {
        SymbolId(f"{module_id.value}.{local_name}"): target
        for (module_id, local_name), (_, target) in final_bindings.items()
        if target is not None
    }
    resolved: dict[SymbolId, SymbolId | None] = {}

    def canonical(symbol: SymbolId) -> SymbolId | None:
        # Each alias has a single successor. Compress the path and mark cycles
        # unresolved without copying the visited set at each re-export.
        path: set[SymbolId] = set()
        result: SymbolId | None
        while symbol in alias_targets:
            if symbol in resolved or symbol in path:
                result = resolved.get(symbol)
                break
            path.add(symbol)
            symbol = alias_targets[symbol]
        else:
            result = symbol if symbol in known_symbols else None
        for alias in path:
            resolved[alias] = result
        return result

    aliases: list[tuple[SymbolId, SymbolId]] = []
    for alias in sorted(alias_targets):
        target = canonical(alias)
        if target is not None and alias != target:
            aliases.append((alias, target))
    return FrozenMap(aliases)


def _find_cycles(
    graph: FrozenMap[ModuleId, tuple[ModuleId, ...]],
    edges: tuple[ImportEdge, ...],
) -> tuple[ImportCycle, ...]:
    components = [
        component
        for component in components_in_dependency_order(graph)
        if len(component) > 1 or (len(component) == 1 and component[0] in graph[component[0]])
    ]
    if not components:
        return ()

    edge_by_pair: dict[tuple[ModuleId, ModuleId], ImportEdge] = {}
    for edge in edges:
        if not edge.is_eager_runtime:
            continue
        edge_by_pair.setdefault((edge.importer, edge.target), edge)
    return tuple(_cycle_witness(component, graph, edge_by_pair) for component in sorted(components))


def _cycle_witness(
    component: tuple[ModuleId, ...],
    graph: FrozenMap[ModuleId, tuple[ModuleId, ...]],
    edge_by_pair: dict[tuple[ModuleId, ModuleId], ImportEdge],
) -> ImportCycle:
    members = frozenset(component)
    start = component[0]
    path: tuple[ModuleId, ...]
    if start in graph[start]:
        path = (start,)
    else:
        path_result = _path_back_to(start, graph, members)
        if path_result is None:
            raise ValueError("strongly connected component has no cycle witness")
        path = path_result
    cycle_edges: list[CycleEdge] = []
    for index, importer in enumerate(path):
        target = path[(index + 1) % len(path)]
        edge = edge_by_pair[(importer, target)]
        cycle_edges.append(CycleEdge(importer, target, edge.location, edge.occurrence_id))
    return ImportCycle(path, tuple(cycle_edges))


def _path_back_to(
    start: ModuleId,
    graph: FrozenMap[ModuleId, tuple[ModuleId, ...]],
    members: frozenset[ModuleId],
) -> tuple[ModuleId, ...] | None:
    # Keep the first depth-first witness in edge order. A fully explored
    # subtree cannot contain an unseen edge back to the start.
    visited = {start}
    frames = [(start, iter(graph[start]))]
    while frames:
        current, children = frames[-1]
        for target in children:
            if target == start and current != start:
                return tuple(node for node, _ in frames)
            if target in members and target not in visited:
                visited.add(target)
                frames.append((target, iter(graph[target])))
                break
        else:
            frames.pop()
    return None
