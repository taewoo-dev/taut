"""Snapshot-local pytest fixture visibility shared by test policies."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property

from taut.analysis.framework.pytest_facts import PYTEST_FIXTURES, PytestFixtureFact
from taut.analysis.framework.pytest_metadata import plugin_names
from taut.analysis.semantic_model import SemanticModel
from taut.domain.facts import FunctionFact, GuardKind
from taut.domain.ids import ModuleId, SymbolId
from taut.domain.relations import BindingKind


@dataclass
class FixtureScope:
    by_name: dict[str, list[PytestFixtureFact]] = field(
        default_factory=dict[str, list[PytestFixtureFact]]
    )
    autouse: set[str] = field(default_factory=set[str])
    gaps: set[str] = field(default_factory=set[str])
    # An explicit name can prove a client's origin for TEST002 without claiming
    # complete imported autouse/dependency coverage for TEST003.
    exported: dict[str, list[PytestFixtureFact]] = field(
        default_factory=dict[str, list[PytestFixtureFact]]
    )
    uncertain_exports: set[str] = field(default_factory=set[str])

    def add(self, fixture: PytestFixtureFact) -> None:
        self.by_name.setdefault(fixture.name, []).append(fixture)
        if fixture.autouse:
            self.autouse.add(fixture.name)
        if fixture.dynamic_options:
            self.gaps.add(f"dynamic fixture options: {fixture.symbol.value}")


class FixtureIndex:
    """Build once per model. Lookups visit only class, module, ancestors and plugins."""

    def __init__(self, model: SemanticModel) -> None:
        self._model = model
        self._local: dict[tuple[ModuleId, SymbolId | None], FixtureScope] = {}
        self._conftests: dict[str, ModuleId] = {}
        self._plugins = FixtureScope()
        self.functions: dict[SymbolId, FunctionFact] = {}
        fixtures = tuple(
            fact
            for fact in model.capability_values(PYTEST_FIXTURES)
            if isinstance(fact, PytestFixtureFact)
        )
        symbols = {fixture.symbol.value: fixture for fixture in fixtures}
        pending: list[str] = []
        modules = {m.value: m for m in model.modules()}
        for module_id in modules.values():
            module = model.module(module_id)
            directory, _, filename = module.module.path.value.rpartition("/")
            if filename == "conftest.py":
                self._conftests[directory] = module_id
            for function in module.functions:
                self.functions.setdefault(function.symbol_id, function)
            if filename == "conftest.py" or any(
                f.name.startswith("test_") for f in module.functions
            ):
                names, gaps = plugin_names(module)
                pending.extend(names)
                self._plugins.gaps.update(gaps)
            # Imported fixtures may have autouse behavior that cannot be established.
            if any(
                item.enclosing_symbol is None and item.imported_name in symbols
                for item in module.imports
            ):
                self._scope(module_id, None).gaps.add(
                    f"imported fixture exports: {module_id.value}"
                )
                self._exports(module_id, self._scope(module_id, None), symbols)

        plugins = self._load_plugins(pending, modules, symbols)
        for fixture in fixtures:
            owner = fixture.function.context.lexical_owner
            self._scope(fixture.module_id, owner).add(fixture)
            if owner is None and fixture.module_id.value in plugins:
                self._plugins.add(fixture)

    def _load_plugins(
        self,
        pending: list[str],
        modules: dict[str, ModuleId],
        symbols: dict[str, PytestFixtureFact],
    ) -> set[str]:
        """Follow transitive pytest_plugins declarations, visiting cycles only once."""
        visited: set[str] = set()
        while pending:
            name = pending.pop()
            if name in visited:
                continue
            visited.add(name)
            plugin_id = modules.get(name)
            if plugin_id is None:
                self._plugins.gaps.add(f"unavailable pytest plugin: {name}")
                continue
            names, gaps = plugin_names(self._model.module(plugin_id))
            pending.extend(names)
            self._plugins.gaps.update(gaps)
            self._plugins.gaps.update(self._scope(plugin_id, None).gaps)
            self._exports(plugin_id, self._plugins, symbols)

        return visited

    def _exports(
        self, module: ModuleId, scope: FixtureScope, fixtures: dict[str, PytestFixtureFact]
    ) -> None:
        assignments = Counter(
            b.local_name for b in self._model.bindings(module) if b.lexical_owner is None
        )
        for item in self._model.module(module).imports:
            source = fixtures.get(item.imported_name)
            if item.enclosing_symbol or not source or not item.is_from:
                continue
            local = item.alias or source.function.name
            name = source.fixture_name or local
            if item.context.guard is not GuardKind.UNCONDITIONAL or assignments[local] != 1:
                scope.uncertain_exports.add(name)
            else:
                scope.exported.setdefault(name, []).append(source)

    def unchanged_parameter(self, function: FunctionFact, name: str) -> bool:
        """Do not transfer fixture approval through a reassigned local."""
        bindings = [
            b
            for b in self._model.bindings(function.module_id)
            if b.lexical_owner == function.symbol_id and b.local_name == name
        ]
        return len(bindings) == 1 and bindings[0].kind is BindingKind.PARAMETER

    @cached_property
    def escaped_helpers(self) -> set[SymbolId]:
        """A callback, alias or ambiguous reference prevents proving all callers."""
        escaped: set[SymbolId] = set()
        unknown: set[str] = set()
        for module_id in self._model.modules():
            module = self._model.module(module_id)
            locations = {
                (call.ref.symbol, call.location.start_line, call.location.start_column)
                for call in module.calls
                if call.ref.symbol is not None
            }
            # An instance or class alias can lose its receiver type. A matching
            # unresolved name may veto an exemption, never grant one.
            for call in module.calls:
                if call.ref.symbol is None:
                    unknown.add(call.ref.written_name.rpartition(".")[-1])
            for ref in module.references:
                escaped.update(ref.ref.candidates)
                symbol = ref.ref.symbol
                if symbol is None and "." in ref.ref.written_name:
                    unknown.add(ref.ref.written_name.rpartition(".")[-1])
                if (
                    symbol is not None
                    and symbol in self.functions
                    and (symbol, ref.location.start_line, ref.location.start_column)
                    not in locations
                ):
                    escaped.add(symbol)
        escaped.update(symbol for symbol, fn in self.functions.items() if fn.name in unknown)
        return escaped

    def _scope(self, module: ModuleId, owner: SymbolId | None) -> FixtureScope:
        key = (module, owner)
        if key not in self._local:
            self._local[key] = FixtureScope()
        return self._local[key]

    def visible(self, test: FunctionFact) -> Iterator[FixtureScope]:
        """Yield groups in precedence order, preserving same-rank ambiguity."""
        owner = test.context.lexical_owner
        if owner is not None and (scope := self._local.get((test.module_id, owner))):
            yield scope
        if scope := self._local.get((test.module_id, None)):
            yield scope
        directory = self._model.module(test.module_id).module.path.value.rpartition("/")[0]
        while True:
            module = self._conftests.get(directory)
            if (
                module is not None
                and module != test.module_id
                and (scope := self._local.get((module, None)))
            ):
                yield scope
            if not directory:
                break
            directory = directory.rpartition("/")[0]
        yield self._plugins
