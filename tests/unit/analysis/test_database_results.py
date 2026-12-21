"""Concrete result types must survive aliases without guessing from method names."""

from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.contracts import ContextManagerProvider, ResolverSettings
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId


def _call(body: str, suffix: str) -> SymbolRef:
    source = make_source(
        "app/api.py",
        "import sqlalchemy as sa\n"
        "from sqlalchemy.dialects.postgresql import insert as add\n"
        "from sqlalchemy.ext.asyncio import AsyncSession as DB\n"
        "from psycopg import Connection as PG, AsyncConnection as AsyncPG\n"
        "async def query(db: DB, x: PG[Row], y: AsyncPG[Row]):\n" + indent(body, "    "),
    )
    facts = analyze(source).modules[ModuleId("app.api")]
    (call,) = [c for c in facts.calls if c.ref.written_name.endswith(suffix)]
    return call.ref


@pytest.mark.parametrize(
    "body,symbol",
    [
        ("sa.select(t).where(p).join(u).limit(4).order_by(c)", "sqlalchemy.Select.order_by"),
        ("q = sa.update(t).where(p)\nq.values(x=1)", "sqlalchemy.Update.values"),
        ("sa.delete(t).where(p).returning(c)", "sqlalchemy.Delete.returning"),
        (
            "add(t).values(a=1).on_conflict_do_nothing()",
            "sqlalchemy.dialects.postgresql.Insert.on_conflict_do_nothing",
        ),
        ("(await db.execute(q)).unique().mappings().all()", "sqlalchemy.engine.MappingResult.all"),
        ("result = await db.scalars(q)\nresult.first()", "sqlalchemy.engine.ScalarResult.first"),
        ("x.execute(q).fetchone()", "psycopg.Cursor.fetchone"),
        ("(await y.execute(q)).fetchall()", "psycopg.AsyncCursor.fetchall"),
    ],
)
def test_statement_and_result_chains(body: str, symbol: str) -> None:
    ref = _call(body, "." + symbol.rsplit(".", 1)[-1])
    assert ref.symbol == SymbolId(symbol)


@pytest.mark.parametrize(
    "body",
    [
        "sa.select(t).commit()",
        "sa.delete(t).values(a=1)",
        "sa.insert(t).on_conflict_do_nothing()",
        "db.execute(q).fetchone()",
        "(await x.execute(q)).fetchone()",
        "y.execute(q).fetchone()",
        "from vendor import select\nselect(t).where(p)",
        "sa = unknown()\nsa.select(t).where(p)",
        "result = x.execute(q)\nresult = unknown()\nresult.fetchone()",
    ],
)
def test_wrong_mode_invalid_method_and_rebinding_never_make_a_driver(body: str) -> None:
    suffix = "." + body.rsplit(".", 1)[1].split("(", 1)[0]
    ref = _call(body, suffix)
    assert ref.symbol is None and not ref.candidates


def _provider(declaration: str, *, asynchronous: bool, fallback: bool) -> SymbolRef:
    configured = ContextManagerProvider(
        SymbolId("app.db.connect"), SymbolId("sqlalchemy.ext.asyncio.AsyncSession"), fallback
    )
    sources = (
        make_source(
            "app/db.py", "import contextlib\nfrom psycopg import Connection\n" + declaration
        ),
        make_source(
            "app/api.py",
            "from app.db import connect\nasync def query():\n"
            + ("    async with " if asynchronous else "    with ")
            + "connect() as conn:\n        conn.execute(query)\n",
        ),
    )
    snap = analyze(*sources, resolver=ResolverSettings(context_manager_providers=(configured,)))
    return next(
        c.ref
        for c in snap.modules[ModuleId("app.api")].calls
        if c.ref.written_name == "conn.execute"
    )


def test_provider_lifetime_does_not_override_a_declared_driver() -> None:
    source = "def connect() -> contextlib.AbstractContextManager[Connection[Row]]: ..."
    assert _provider(source, asynchronous=False, fallback=True).symbol == SymbolId(
        "psycopg.Connection.execute"
    )
    assert _provider(source, asynchronous=True, fallback=True).symbol is None
    assert _provider(source, asynchronous=False, fallback=False).symbol == SymbolId(
        "sqlalchemy.ext.asyncio.AsyncSession.execute"
    )


def test_only_untyped_async_manager_uses_legacy_default() -> None:
    source = "def connect(): ..."
    assert _provider(source, asynchronous=True, fallback=True).symbol == SymbolId(
        "sqlalchemy.ext.asyncio.AsyncSession.execute"
    )
    assert _provider(source, asynchronous=False, fallback=True).symbol is None


def test_optional_manager_result_is_never_promoted_to_a_definite_session() -> None:
    source = "def connect() -> contextlib.AbstractAsyncContextManager[Connection[Row] | None]: ..."
    ref = _provider(source, asynchronous=True, fallback=True)
    assert ref.state is ResolutionState.CONDITIONAL
    assert ref.candidates == (SymbolId("psycopg.Connection.execute"),)


@pytest.mark.parametrize("annotation", ["Any", "object", "Self", "Any | object"])
def test_opaque_receiver_is_not_a_resolved_method(annotation: str) -> None:
    mod = make_source(
        "app/api.py",
        f"from typing import Any, Self\ndef f(db: {annotation}):\n    db.commit()\n",
    )
    (call,) = analyze(mod).modules[ModuleId("app.api")].calls
    assert call.ref.state is ResolutionState.UNRESOLVED
    assert call.ref.symbol is None and not call.ref.candidates


@pytest.mark.parametrize("typing", ["typing", "typing_extensions"])
def test_inherited_self_return_preserves_concrete_receiver(typing: str) -> None:
    models = make_source(
        "app/core.py",
        f"from {typing} import Self\n"
        "class Base:\n"
        "    def updated(self) -> Self: return self\n"
        "class Journal(Base):\n"
        "    def commit(self): pass\n",
    )
    client = make_source(
        "app/user.py",
        "from app.core import Journal\ndef run(j: Journal):\n    j.updated().commit()\n",
    )
    facts = analyze(models, client).modules[ModuleId("app.user")]
    (call,) = [c for c in facts.calls if c.ref.written_name.endswith(".commit")]
    assert call.ref.symbol == SymbolId("app.core.Journal.commit")


@pytest.mark.parametrize(
    "annotation", ["object", "Unknown[T]", "contextlib.AbstractAsyncContextManager[object]"]
)
def test_unusable_declaration_never_creates_a_sqlalchemy_session(annotation: str) -> None:
    source = f"def connect() -> {annotation}: ..."
    ref = _provider(source, asynchronous=True, fallback=True)
    assert ref.symbol is None and not ref.candidates
