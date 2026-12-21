"""Frozen compound flows. Change only the type behind the public export in each pair."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.check_service import ResidentCheckSession
from taut.domain.ids import ModuleId

# Same public API, source and policy in each pair. The Journal is unrelated to SQLAlchemy.
JOURNAL = """
class Journal:
    async def commit(self) -> None: pass
    async def rollback(self) -> None: pass
    async def execute(self, statement: object) -> None: pass
"""


@dataclass(frozen=True)
class Trial:
    label: str
    operation: str
    router: str
    public: str = ""


TRIALS = (
    Trial(
        "imported-async-selection",
        "commit",
        """
from app.public import choose_client as choose

async def store(main: Db, standby: Db, failover: bool):
    client = await choose(main, standby, failover)
    await client.commit()
""",
        """
async def choose_client(main: Db, standby: Db, failover: bool) -> Db:
    return standby if failover else main
""",
    ),
    Trial(
        "imported-nullable-lookup",
        "rollback",
        """
from app.public import lookup

async def cancel(pool: dict[str, Db], tenant: str):
    client = lookup(pool, tenant)
    if client is not None:
        await client.rollback()
""",
        """
def lookup(pool: dict[str, Db], tenant: str) -> Db | None:
    return pool.get(tenant)
""",
    ),
    Trial(
        "imported-request-context",
        "execute",
        """
from app.public import RequestContext

async def search(context: RequestContext, statement):
    await context.reader.execute(statement)
""",
        """
from dataclasses import dataclass

@dataclass(slots=True)
class RequestContext:
    reader: Db
""",
    ),
    Trial(
        "indexed-bound-operation",
        "execute",
        """
from collections.abc import Mapping, Sequence

async def query(pool: Mapping[str, Sequence[Db]], tenant: str, statement):
    primary = pool[tenant][0]
    run = primary.execute
    await run(statement)
""",
    ),
    Trial(
        "equivalent-branch-merge",
        "commit",
        """
from collections.abc import Mapping

async def finish(default: Db, overrides: Mapping[str, Db], region: str):
    if region in overrides:
        writer = overrides[region]
    else:
        writer = default
    await writer.commit()
""",
    ),
    Trial(
        "field-nested-bucket",
        "execute",
        """
class ReadPool:
    def __init__(self, readers: dict[str, list[Db]]):
        self.readers = readers

    async def query(self, tenant: str, statement):
        replicas = self.readers[tenant]
        await replicas[-1].execute(statement)
""",
    ),
    Trial(
        "nullable-fallback-assignment",
        "rollback",
        """
from typing import Annotated

async def discard(requested: Annotated[Db | None, 'tenant'], fallback: Db):
    if requested is None:
        requested = fallback
    await requested.rollback()
""",
    ),
    Trial(
        "captured-indexed-method",
        "rollback",
        """
from collections.abc import Sequence

async def cancel(pool: Sequence[Db]):
    abort = pool[0].rollback

    async def cleanup() -> None:
        await abort()

    await cleanup()
""",
    ),
    Trial(
        "single-caller-callback",
        "commit",
        """
from collections.abc import Awaitable, Callable

async def complete(action: Callable[[], Awaitable[None]]) -> None:
    await action()

async def save(writer: Db):
    await complete(writer.commit)
""",
    ),
    Trial(
        "typed-pair-unpack",
        "commit",
        """
async def finalize(record: tuple[str, Db]):
    tenant, writer = record
    await writer.commit()
    return tenant
""",
    ),
    Trial(
        "filtered-comprehension",
        "execute",
        """
async def fanout(readers: list[Db | None], statement):
    return [await reader.execute(statement) for reader in readers if reader is not None]
""",
    ),
    Trial(
        "async-context-manager",
        "rollback",
        """
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

@asynccontextmanager
async def lease(session: Db) -> AsyncIterator[Db]:
    yield session

async def cancel(session: Db):
    async with lease(session) as client:
        await client.rollback()
""",
    ),
)


@pytest.mark.parametrize("case", TRIALS, ids=[item.label for item in TRIALS])
@pytest.mark.parametrize("database", [True, False], ids=["db", "journal"])
def test_compound_call_identity(tmp_path: Path, case: Trial, database: bool) -> None:
    request = session_project(tmp_path, SESSION_DEPENDENCIES + JOURNAL)
    export = "Session" if database else "Journal"
    sources = {
        "app/public.py": f"from app.deps import {export} as Db\n" + case.public,
        "app/api.py": "from app.public import Db\n" + case.router,
    }
    for path, code in sources.items():
        compile(code, path, "exec")
        (tmp_path / path).write_text(code)
    with ResidentCheckSession(tmp_path) as session:
        result = session.check(request)
        snapshot = session.last_snapshot
        assert snapshot is not None
        name = "sqlalchemy.ext.asyncio.AsyncSession" if database else "app.deps.Journal"
        methods = [
            c.ref.symbol.value
            for c in snapshot.modules[ModuleId("app.api")].calls
            if c.ref.symbol and c.ref.symbol.value == f"{name}.{case.operation}"
        ]
        assert len(methods) == 1
    assert result.report and result.report.assurance.complete
    assert result.coverage and not result.coverage.indeterminate
    assert result.exit_code == int(database)
    if database:
        (finding,) = result.report.diagnostics
        evidence = {entry.key: entry.value for entry in finding.evidence}
        assert finding.primary_location.path.value == "app/api.py"
        if case.operation == "execute":
            assert finding.rule_id.value == "BOUNDARY001"
            assert evidence["forbidden_pattern"] == "sqlalchemy.ext.asyncio.AsyncSession.execute"
        else:
            assert finding.rule_id.value == "TX001"
            assert evidence["effect"] == f"tx.{case.operation}"
    else:
        assert not result.report.diagnostics
