from __future__ import annotations

from collections import Counter

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.analysis.framework.pydantic_facts import PYDANTIC_FIELDS
from taut.analysis.framework.pytest_facts import PYTEST_FIXTURES
from taut.analysis.semantic_model import SnapshotSemanticModel
from taut.configuration.effective_policy import BoundaryPolicy, CodeConventionPolicy
from taut.configuration.manifest import Role, Zone
from taut.domain.frozen import FrozenMap
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.incremental import ChangeSet, ImpactGraph
from taut.policy.context import PolicyContext
from taut.policy.engine import PolicyEngine
from taut.policy.rules import builtin_rule_registry


def test_provider_indexes_do_not_rescan_every_module(monkeypatch: pytest.MonkeyPatch) -> None:
    files = [
        make_source(
            f"tests/test_{i}.py",
            "import pytest\n@pytest.fixture\ndef value(): return 1\ndef test_it(value): pass",
        )
        for i in range(20)
    ]
    files.extend(
        make_source(
            f"app/schema{i}.py",
            "from pydantic import BaseModel\nclass Data(BaseModel):\n    value: int",
        )
        for i in range(20)
    )
    context = make_context(
        analyze(*files),
        roles={"unit": ("tests/*",), "schema": ("app/*",)},
        zones={"test": ("tests/*",)},
        code_policy=CodeConventionPolicy(
            schema_roles=frozenset({Role("schema")}),
            test_fixture_allowed_roles=FrozenMap({Role("unit"): frozenset({Role("unit")})}),
        ),
    )
    reads: Counter[str] = Counter()
    original = SnapshotSemanticModel.capability_values

    def observe(model: SnapshotSemanticModel, capability: str) -> tuple[object, ...]:
        reads[capability] += 1
        return original(model, capability)

    monkeypatch.setattr(SnapshotSemanticModel, "capability_values", observe)
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    assert reads[PYTEST_FIXTURES] == reads[PYDANTIC_FIELDS] == 1
    assert len([f for f in result.findings if f.rule_id == RuleId("API002")]) == 20
    assert not any(f.rule_id == RuleId("TEST003") for f in result.findings)


def test_registration_tags_require_all_registrations_in_same_zone() -> None:
    imports = "from fastapi import FastAPI\nfrom app.router import router\napp = FastAPI()\n"
    context = make_context(
        analyze(
            make_source("app/router.py", "from fastapi import APIRouter\nrouter = APIRouter()"),
            make_source("app/start.py", imports + "app.include_router(router, tags=['x'])"),
            make_source(
                "tests/test_app.py",
                imports + "app.include_router(router)\napp.include_router(router, tags=['x'])",
            ),
        ),
        roles={"router": ("app/*",), "test": ("tests/*",)},
        zones={"test": ("tests/*",)},
    )
    router = SymbolId("app.router.router")
    assert context.router_tags == {(Zone("prod"), router): True, (Zone("test"), router): False}


@pytest.mark.parametrize(
    ("rule", "consumer", "original", "changed"),
    [
        (
            "API001",
            "from fastapi import APIRouter\nfrom app.shared import OPTIONS\n"
            "router = APIRouter()\n@router.get('/', **OPTIONS)\n"
            "def endpoint():\n    'Returns an integer.'\n    return 1",
            "OPTIONS = {'response_model': int, 'responses': {}}",
            "OPTIONS = {'response_model': int}",
        ),
        (
            "WIRING001",
            "from app.shared import create\nclient = create()",
            "def create(): return None",
            "from httpx import AsyncClient\ndef create(): return AsyncClient()",
        ),
        (
            "CONFIG001",
            "from app.shared import Settings\nsettings = Settings()",
            "class Settings: pass",
            "from pydantic_settings import BaseSettings\nclass Settings(BaseSettings): pass",
        ),
        (
            "SESSION003",
            "from sqlalchemy.ext.asyncio import AsyncSession\n"
            "def _helper(session: AsyncSession): pass",
            "pass",
            "from app.consumer import _helper\n_helper(None)",
        ),
    ],
    ids=["endpoint", "factory", "settings", "private-caller"],
)
def test_cross_module_index_updates_match_fresh_results(
    rule: str, consumer: str, original: str, changed: str
) -> None:
    def build(content: str) -> PolicyContext:
        return make_context(
            analyze(
                make_source("app/consumer.py", consumer),
                make_source("app/shared.py", content),
            ),
            roles={"service": ("app/consumer.py",), "shared": ("app/shared.py",)},
            boundary_policy=BoundaryPolicy(
                service_roles=frozenset({Role("service")}),
                external_client_constructors=(SymbolId("httpx.AsyncClient"),),
                session_type_symbols=(SymbolId("sqlalchemy.ext.asyncio.AsyncSession"),),
            ),
            code_policy=CodeConventionPolicy(router_roles=frozenset({Role("service")})),
        )

    engine = PolicyEngine(builtin_rule_registry())
    before = build(original)
    previous = engine.run_tracked(before)
    changes = ChangeSet(frozenset(), frozenset({ModuleId("app.shared")}), frozenset())
    impacted = {ModuleId("app.shared")}
    if rule != "SESSION003":
        impacted.add(ModuleId("app.consumer"))
    for content in (changed, original):
        current = build(content)
        updated = engine.run_incremental(
            current, before, previous, changes, ImpactGraph(frozenset(impacted))
        )
        fresh = engine.run(current)
        assert not updated.state.full_rerun
        assert not fresh.engine_issues
        assert any(
            f.rule_id == RuleId(rule) and f.primary_location.path.value == "app/consumer.py"
            for f in fresh.findings
        ) == (content == changed)
        assert updated.result == fresh
        previous, before = updated, current
