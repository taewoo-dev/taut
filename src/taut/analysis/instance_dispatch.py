"""Refine calls on method receivers using declarations from the current snapshot."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable

from taut.analysis.contracts import ModuleAnalysisResult, TypeTarget, type_candidates
from taut.domain.ids import SymbolId


class InstanceDispatch:
    """Retain competing implementations when a subclass shadows a method."""

    def __init__(
        self,
        results: tuple[ModuleAnalysisResult, ...],
        canonical: Callable[[SymbolId], TypeTarget | None],
    ) -> None:
        self._children: dict[SymbolId, set[SymbolId]] = defaultdict(set)
        self._declared: dict[SymbolId, set[str]] = defaultdict(set)
        self._methods: set[tuple[SymbolId, str]] = set()
        self._cache: dict[tuple[SymbolId, str], TypeTarget] = {}
        classes = {cls.symbol_id for item in results for cls in item.facts.classes}
        for item in results:
            self._record(item, classes, canonical)

    def _record(
        self,
        item: ModuleAnalysisResult,
        classes: set[SymbolId],
        canonical: Callable[[SymbolId], TypeTarget | None],
    ) -> None:
        for cls in item.facts.classes:
            for base in cls.bases:
                for symbol in base.symbols:
                    for parent in type_candidates(canonical(symbol) or symbol):
                        if parent in classes:
                            self._children[parent].add(cls.symbol_id)
        self._declarations(item, classes)

    def _declarations(self, item: ModuleAnalysisResult, classes: set[SymbolId]) -> None:
        for method in item.facts.functions:
            container, _, name = method.symbol_id.value.rpartition(".")
            if container and (owner := SymbolId(container)) in classes:
                self._declared[owner].add(name)
                if not method.decorators:
                    self._methods.add((owner, name))
        for field in item.facts.fields:
            if field.owner_symbol is not None and field.owner_symbol in classes:
                self._declared[field.owner_symbol].add(field.name)
        for binding in item.facts.bindings:
            if binding.lexical_owner is not None and binding.lexical_owner in classes:
                self._declared[binding.lexical_owner].add(binding.local_name)

    def receiver(self, owner: SymbolId, name: str) -> TypeTarget:
        key = owner, name
        if key in self._cache:
            return self._cache[key]
        seen = {owner}
        pending = list(self._children.get(owner, ()))
        methods = {owner}
        uncertain = False
        while pending:
            child = pending.pop()
            if child in seen:
                continue
            seen.add(child)
            declared = self._declared[child]
            if name in declared or "__getattribute__" in declared:
                uncertain = True
                if (child, name) in self._methods:
                    methods.add(child)
            pending.extend(self._children.get(child, ()))
        result: TypeTarget = tuple(sorted(methods)) if uncertain else owner
        self._cache[key] = result
        return result
