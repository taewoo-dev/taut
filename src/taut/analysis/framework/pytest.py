from __future__ import annotations

from taut.analysis.framework.pytest_facts import (
    PYTEST_FIXTURES,
    PYTEST_PROVIDER_ID,
    PYTEST_PROVIDER_VERSION,
    PytestFixtureFact,
)
from taut.analysis.providers import CapabilitySpec
from taut.domain.facts import GuardKind, ResolutionState
from taut.domain.frozen import FrozenMap
from taut.domain.ids import ModuleId
from taut.domain.snapshot import AnalysisSnapshot


class PytestProvider:
    id = PYTEST_PROVIDER_ID
    version = PYTEST_PROVIDER_VERSION
    provides = frozenset({CapabilitySpec(PYTEST_FIXTURES)})

    def analyze(self, snapshot: AnalysisSnapshot) -> FrozenMap[str, tuple[object, ...]]:
        fixtures: list[PytestFixtureFact] = []
        for module in snapshot.modules.values():
            decorators = {
                item.decorated_symbol: item
                for item in module.decorators
                if (
                    item.ref.state is not ResolutionState.RESOLVED
                    and item.ref.written_name
                    in {"fixture", "pytest.fixture", "pytest_asyncio.fixture"}
                )
                or (
                    item.ref.symbol is not None
                    and item.ref.symbol.value
                    in {
                        "pytest.fixture",
                        "_pytest.fixtures.fixture",
                        "pytest_asyncio.fixture",
                        "pytest_asyncio.plugin.fixture",
                    }
                )
            }
            for function in module.functions:
                decorator = decorators.get(function.symbol_id)
                if decorator is None:
                    continue
                options = {argument.name: argument.value for argument in decorator.arguments}
                name = options.get("name")
                autouse = options.get("autouse")
                dynamic = function.context.guard is not GuardKind.UNCONDITIONAL
                dynamic |= any(argument.name is None for argument in decorator.arguments)
                dynamic |= name is not None and name.literal_kind != "str"
                dynamic |= autouse is not None and autouse.literal_kind != "bool"
                fixtures.append(
                    PytestFixtureFact(
                        function.symbol_id,
                        function.module_id,
                        function,
                        tuple(sorted(parameter.name for parameter in function.parameters)),
                        decorator.ref.state,
                        function.provenance,
                        fixture_name=(name.literal_value or "").strip("'\"")
                        if name is not None
                        else None,
                        autouse=autouse is not None and autouse.literal_value == "True",
                        dynamic_options=dynamic,
                    )
                )
        return FrozenMap(((PYTEST_FIXTURES, tuple(sorted(fixtures))),))

    def analyze_incremental(
        self,
        snapshot: AnalysisSnapshot,
        previous: FrozenMap[str, tuple[object, ...]],
        impacted: frozenset[ModuleId],
    ) -> FrozenMap[str, tuple[object, ...]]:
        del previous, impacted
        return self.analyze(snapshot)


__all__ = [
    "PYTEST_FIXTURES",
    "PYTEST_PROVIDER_ID",
    "PytestFixtureFact",
    "PytestProvider",
]
