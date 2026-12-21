from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_DB = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")
_JOURNAL = SymbolId("app.contracts.Journal.commit")
_TYPES = """\
from collections.abc import Callable, Iterator, AsyncIterator
from typing import AsyncGenerator, ContextManager
from contextlib import asynccontextmanager as manage, contextmanager, AbstractAsyncContextManager
from sqlalchemy.ext.asyncio import AsyncSession
class Journal: pass
"""
_PROVIDER = """
@manage
async def lease() -> AsyncIterator[Db]:
    yield resource
"""
_FACTORIES = """
Factory = Callable[[], AbstractAsyncContextManager[Db]]
class Deps:
    factory: Factory
    @manage
    async def lease(self) -> AsyncGenerator[Db, None]:
        yield resource
class Job:
    deps: Deps
"""


def _commit(
    declarations: str,
    body: str,
    *,
    target: str = "AsyncSession",
    prefix: str = "",
    params: str = "",
) -> SymbolRef:
    snapshot = analyze(
        make_source("app/contracts.py", _TYPES + f"Db = {target}\n" + declarations),
        make_source(
            "app/public.py", "from app.contracts import lease as session, Factory, Deps, Job"
        ),
        make_source(
            "app/api.py",
            "from app.public import session, Factory, Deps, Job\n"
            + prefix
            + f"\nasync def run({params}):\n"
            + indent(body, "    "),
        ),
    )
    assert not snapshot.issues
    module = snapshot.modules[ModuleId("app.api")]
    (call,) = (call for call in module.calls if call.ref.written_name.endswith(".commit"))
    assert any(
        ref.context.parent_fact_id == call.id and ref.ref == call.ref for ref in module.references
    )
    return call.ref


@pytest.mark.parametrize("target,expected", [("AsyncSession", _DB), ("Journal", _JOURNAL)])
@pytest.mark.parametrize(
    "statement, params",
    [
        ("async with session()", ""),
        ("async with factory()", "factory: Factory"),
        ("async with job.deps.factory()", "job: Job"),
        ("async with deps.lease()", "deps: Deps"),
        ("deps = deps or Deps()\nasync with deps.factory()", "deps: Deps | None"),
        ("async with port.factory()", "port: Port"),
        ("with sync()", "sync: SyncFactory"),
    ],
)
def test_reexported_and_typed_factories_are_only_consumed_on_context_entry(
    statement: str, params: str, target: str, expected: SymbolId
) -> None:
    prefix = """\
from typing import Callable, ContextManager
from app.contracts import Db
SyncFactory = Callable[[], ContextManager[Db]]
class Port:
    factory: Factory
"""
    result = _commit(
        _PROVIDER + _FACTORIES,
        statement + " as conn:\n    writer = conn\n    await writer.commit()",
        params=params,
        prefix=prefix,
        target=target,
    )
    assert result.symbol == expected


def test_sync_contextmanager_links_a_reexported_type() -> None:
    ref = _commit(
        "@contextmanager\ndef lease() -> Iterator[Db]: yield resource",
        "with session() as conn:\n    conn.commit()",
    )
    assert ref.symbol == _DB


@pytest.mark.parametrize(
    "declarations, body",
    [
        (_PROVIDER, "with session() as conn: conn.commit()"),
        (_PROVIDER, "await session().commit()"),
        (_PROVIDER, "session = unknown()\nasync with session() as conn: conn.commit()"),
        (_PROVIDER, "async with session() as conn:\n    conn = unknown()\n    conn.commit()"),
        (_PROVIDER + "\nlease = other()", "async with session() as conn: conn.commit()"),
        (_PROVIDER.replace("@manage", ""), "async with session() as conn: conn.commit()"),
        (_PROVIDER.replace("@manage", "@custom"), "async with session() as conn: conn.commit()"),
        (_PROVIDER.replace("yield", "return"), "async with session() as conn: conn.commit()"),
        (_FACTORIES, "with factory() as conn: conn.commit()"),
        (_FACTORIES, "factory = other()\nasync with factory() as conn: conn.commit()"),
        (_FACTORIES, "await factory().commit()"),
        (
            _FACTORIES.replace("factory: Factory", "factory: Factory\n    factory = unknown()"),
            "async with deps.factory() as conn: conn.commit()",
        ),
        (_FACTORIES, "deps = deps or Other()\nasync with deps.factory() as conn: conn.commit()"),
        (
            "from vendor import AbstractAsyncContextManager\n" + _FACTORIES,
            "async with factory() as conn: conn.commit()",
        ),
    ],
)
def test_incompatible_protocols_rebinding_and_ordinary_calls_do_not_use_context_items(
    declarations: str, body: str
) -> None:
    ref = _commit(declarations, body, params="factory: Factory, deps: Deps")
    assert ref.symbol != _DB and _DB not in ref.candidates


def test_guarded_nullable_manager_and_mixed_yields() -> None:
    body = "async with session() as conn:\n    await conn.commit()"
    nullable = _commit(_PROVIDER, body, target="AsyncSession | None")
    assert nullable.state is ResolutionState.CONDITIONAL
    narrowed = _commit(
        _PROVIDER,
        body.replace("await", "if conn is not None:\n        await"),
        target="AsyncSession | None",
    )
    assert narrowed.symbol == _DB
    mixed = _commit(_PROVIDER, body, target="Journal | AsyncSession")
    assert mixed.state is ResolutionState.AMBIGUOUS
    assert mixed.candidates == (_JOURNAL, _DB)


def test_conditional_import_retains_possible_managed_receiver() -> None:
    ref = _commit(
        _PROVIDER,
        "if flag:\n    from app.contracts import lease as db\n"
        "else:\n    from fake import enter as db\n"
        "async with db() as conn: await conn.commit()",
    )
    assert ref.state is ResolutionState.CONDITIONAL
    assert ref.candidates == (_DB,)
