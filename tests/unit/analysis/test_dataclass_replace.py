"""Keep declared receiver identities across standard dataclass copies."""

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId


def _operation(copy: str, setup: str = "from dataclasses import replace") -> SymbolRef:
    definitions = make_source(
        "app/config.py",
        """from dataclasses import dataclass
from sqlalchemy.ext.asyncio import AsyncSession
@dataclass(frozen=True)
class Resources:
    database: AsyncSession
    name: str
""",
    )
    handler = make_source(
        "app/worker.py",
        f"""from app.config import Resources
{setup}

def work(resources: Resources, flag: bool):
    if flag:
        resources = {copy}
    async def act():
        await resources.database.commit()
    return act
""",
    )
    snapshot = analyze(definitions, handler)
    calls = snapshot.modules[ModuleId("app.worker")].calls
    return next(c.ref for c in calls if c.ref.written_name == "resources.database.commit")


@pytest.mark.parametrize(
    "setup, invocation",
    [
        ("from dataclasses import replace", "replace(resources, name='test')"),
        ("import dataclasses as dc", "dc.replace(resources, name='demo')"),
        ("from dataclasses import replace as copy", "copy(resources)"),
    ],
)
def test_same_class_branches_keep_the_declared_database_type(setup: str, invocation: str) -> None:
    ref = _operation(invocation, setup)
    assert ref.state is ResolutionState.RESOLVED
    assert ref.symbol == SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")


@pytest.mark.parametrize(
    "setup, invocation",
    [
        ("from custom import replace", "replace(resources)"),
        ("from dataclasses import replace", "replace(resources, **unknown)"),
        ("from dataclasses import replace", "replace(*others)"),
        ("from dataclasses import replace", "replace(other)"),
    ],
)
def test_unproven_copy_must_not_claim_any_unique_receiver(setup: str, invocation: str) -> None:
    ref = _operation(invocation, setup)
    assert ref.state is ResolutionState.CONDITIONAL
    assert ref.candidates == (SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit"),)
