from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.contracts import ContextManagerProvider, ResolverSettings
from taut.domain.facts import SymbolRef
from taut.domain.ids import SymbolId

_DB = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.rollback")


def _rollback(source: str, *, configured: str | None = None) -> SymbolRef:
    providers = (
        (ContextManagerProvider(SymbolId("app.api.lease"), SymbolId(configured)),)
        if configured
        else ()
    )
    snapshot = analyze(
        make_source(
            "app/api.py",
            "from sqlalchemy.ext.asyncio import AsyncSession as Db\n"
            "from app.ports import Journal\n"
            "import contextlib\n"
            "from contextlib import asynccontextmanager as manage\n"
            "from typing import Generator, AsyncGenerator\n"
            "from collections.abc import AsyncIterator, Iterator\n" + source,
        ),
        resolver=ResolverSettings(context_manager_providers=providers),
    )
    (call,) = (
        call
        for module in snapshot.modules.values()
        for call in module.calls
        if call.ref.written_name == "client.rollback"
    )
    return call.ref


@pytest.mark.parametrize(
    ("prefix", "decorator", "result"),
    [
        ("async ", "manage", "AsyncIterator[Db]"),
        ("async ", "contextlib.asynccontextmanager", "AsyncGenerator[Db, None]"),
        ("", "contextlib.contextmanager", "Iterator[Db]"),
        ("", "contextlib.contextmanager", "'Generator[Db, None, None]'"),
    ],
)
def test_contextlib_yields_type_from_matching_iterator_or_generator(
    prefix: str, decorator: str, result: str
) -> None:
    source = f"""
@{decorator}
{prefix}def lease(session: Db) -> {result}:
    try:
        yield session
    finally:
        pass

async def save(s: Db):
    {prefix}with lease(s) as client:
        await client.rollback()
"""
    assert _rollback(source).symbol == _DB
    assert _rollback(source, configured="app.ports.Journal").symbol == SymbolId(
        "app.ports.Journal.rollback"
    )


@pytest.mark.parametrize(
    ("decorator", "annotation", "statement"),
    [
        ("", "AsyncIterator[Db]", "async with"),
        ("@manage", "AsyncIterator[Db]", "with"),
        ("@contextlib.contextmanager", "AsyncIterator[Db]", "async with"),
        ("@manage", "Iterator[Db]", "async with"),
        ("@manage", "AsyncIterator[Journal]", "async with"),
        ("@manage", "AsyncIterator[Db]", "call"),
        (
            "from app.fake import asynccontextmanager\n@asynccontextmanager",
            "AsyncIterator[Db]",
            "async with",
        ),
        ("@manage\n@other", "AsyncIterator[Db]", "async with"),
    ],
)
def test_unrelated_or_mismatched_contexts_are_not_typed_as_sessions(
    decorator: str, annotation: str, statement: str
) -> None:
    body = (
        "client = lease(s)\n    await client.rollback()"
        if statement == "call"
        else f"{statement} lease(s) as client:\n        await client.rollback()"
    )
    result = _rollback(f"""
{decorator}
async def lease(session) -> {annotation}:
    yield session

async def save(s):
    {body}
""")
    assert result.symbol != _DB and _DB not in result.candidates


def test_nested_yield_does_not_turn_an_ordinary_function_into_a_manager() -> None:
    ref = _rollback("""
@manage
async def lease() -> AsyncIterator[Db]:
    async def inner():
        yield object()
    return inner()

async def run():
    async with lease() as client:
        await client.rollback()
""")
    assert ref.symbol != _DB and _DB not in ref.candidates


def test_rebinding_manager_name_invalidates_generator_evidence() -> None:
    ref = _rollback("""
@manage
async def lease(s: Db) -> AsyncIterator[Db]:
    yield s

lease = other_provider()

async def run(s):
    async with lease(s) as client:
        await client.rollback()
""")
    assert ref.symbol != _DB and _DB not in ref.candidates
