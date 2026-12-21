from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.module_cache import CacheMetadata, decode_module_result, encode_module_result
from taut.analysis.python.language_adapter import PythonAstAdapter
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_DB = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")
_JOURNAL = SymbolId("app.context.Journal.commit")
_TYPES = """\
from sqlalchemy.ext.asyncio import AsyncSession
class Journal:
    async def commit(self): pass
"""
_CONTEXT = """\
class Pool:
    @property
    def session(self) -> Db: ...

    async def checkout(self) -> Db: ...

class Base:
    pool: Pool

class Context(Base):
    def select(self) -> Pool: ...

def create() -> Context: ...
"""


def _call(declarations: str, body: str, alias: str = "AsyncSession") -> SymbolRef:
    snapshot = analyze(
        make_source("app/context.py", _TYPES + f"Db = {alias}\n" + declarations),
        make_source("app/public.py", "from .context import Context as SessionContext, create"),
        make_source(
            "app/api.py",
            "from .public import SessionContext, create\n"
            "async def run(ctx: SessionContext):\n" + indent(body, "    "),
        ),
    )
    assert not snapshot.issues
    module = snapshot.modules[ModuleId("app.api")]
    (call,) = [call for call in module.calls if call.ref.written_name.endswith(".commit")]
    reference = next(
        ref
        for ref in module.references
        if ref.context.parent_fact_id == call.id and ref.ref == call.ref
    )
    assert any(
        use.occurrence_id == reference.id and use.ref == call.ref
        for use in snapshot.relations.use_edges
    )
    return call.ref


@pytest.mark.parametrize("alias, expected", [("AsyncSession", _DB), ("Journal", _JOURNAL)])
@pytest.mark.parametrize(
    "body",
    [
        "await ctx.pool.session.commit()",
        "await ctx.select().session.commit()",
        "await create().pool.session.commit()",
        "await create().select().session.commit()",
        "await (await create().pool.checkout()).commit()",
        "current = create()\npool = current.select()\n"
        "writer = await pool.checkout()\nawait writer.commit()",
        "pool = ctx.pool\ns = pool.session\nawait s.commit()",
    ],
)
def test_explicit_receiver_paths_preserve_the_declared_type(
    body: str, alias: str, expected: SymbolId
) -> None:
    assert _call(_CONTEXT, body, alias).symbol == expected


@pytest.mark.parametrize(
    "declarations,body",
    [
        (
            "from vendor import property\nclass Context:\n"
            "    @property\n    def session(self) -> Db: ...",
            "await ctx.session.commit()",
        ),
        (
            "class Context:\n    @property\n    async def session(self) -> Db: ...",
            "await ctx.session.commit()",
        ),
        (
            "class Context:\n    @property\n    def session(self) -> Db:\n        yield value",
            "await ctx.session.commit()",
        ),
        ("class Context:\n    @custom\n    def db(self) -> Db: ...", "await ctx.db().commit()"),
        ("class Context:\n    def db(self) -> Db: yield item", "await ctx.db().commit()"),
        (
            "class Context:\n    if debug:\n        def db(self) -> Journal: ...\n"
            "    else:\n        def db(self) -> Db: ...",
            "await ctx.db().commit()",
        ),
        (
            "class Context:\n    def db(self) -> Db: ...\n    if debug: db = unknown()",
            "await ctx.db().commit()",
        ),
        (
            "class Context:\n    @property\n    def db(self) -> Db: ...\n"
            "    if debug: db = unknown()",
            "await ctx.db.commit()",
        ),
        ("class Context:\n    def db(self) -> Db: ...", "await (await ctx.db()).commit()"),
        (_CONTEXT, "await ctx.pool.checkout().commit()"),
        (_CONTEXT, "await create().unknown.session.commit()"),
        (_CONTEXT, "current = create()\ncurrent = unknown()\nawait current.pool.session.commit()"),
        (
            "class Base:\n    session: Db\nclass Context(Base):\n    session = unknown()",
            "await ctx.session.commit()",
        ),
        (
            "class Base:\n    session: Db\nclass Context(Base):\n"
            "    def __init__(self): self.session = unknown()",
            "await ctx.session.commit()",
        ),
        (
            "class Base:\n    session: Db\nclass Context(Base, Other): pass",
            "await ctx.session.commit()",
        ),
        (
            "class Context:\n    @property\n    def session(self) -> Db: ...\n"
            "    session = unknown()",
            "await ctx.session.commit()",
        ),
    ],
)
def test_no_inference_across_opaque_paths_or_shadowed_declarations(
    declarations: str, body: str
) -> None:
    ref = _call(declarations, body)
    assert ref.symbol != _DB and _DB not in ref.candidates


def test_inherited_access_respects_explicit_override() -> None:
    declarations = "class Base:\n    session: Db\nclass Context(Base):\n    session: Journal"
    assert _call(declarations, "await ctx.session.commit()").symbol == _JOURNAL


def test_mixed_receivers_and_unknown_branches_stay_uncertain() -> None:
    mixed = _call(_CONTEXT, "await create().pool.session.commit()", "AsyncSession | Journal")
    assert mixed.state is ResolutionState.AMBIGUOUS
    assert mixed.candidates == (_JOURNAL, _DB)
    partial = _call(
        _CONTEXT.replace("pool: Pool", "pool: Pool | Journal"),
        "await ctx.pool.session.commit()",
    )
    assert partial.state is ResolutionState.CONDITIONAL
    assert partial.candidates == (_DB,)


def test_guard_only_narrows_nullable_property_at_the_guarded_access() -> None:
    declarations = _CONTEXT.replace("session(self) -> Db", "session(self) -> Db | None")
    assert (
        _call(declarations, "await ctx.pool.session.commit()").state is ResolutionState.CONDITIONAL
    )
    guarded = _call(declarations, "s = ctx.pool.session\nif s is not None:\n    await s.commit()")
    assert guarded.symbol == _DB


def test_local_inherited_property_supports_self_and_a_safe_override() -> None:
    snapshot = analyze(
        make_source(
            "app/context.py",
            _TYPES
            + """
class Base:
    @property
    def session(self) -> AsyncSession: ...
class Service(Base):
    async def run(self): await self.session.commit()
class Safe(Base):
    @property
    def session(self) -> Journal: ...
    async def run(self): await self.session.commit()
""",
        )
    )
    calls = snapshot.modules[ModuleId("app.context")].calls
    assert [c.ref.symbol for c in calls] == [_DB, _JOURNAL]


def test_receiver_paths_survive_module_serialization() -> None:
    source = make_source(
        "app/api.py",
        "from .context import create\nasync def f(): await create().pool.session.commit()",
    )
    adapter = PythonAstAdapter()
    result = adapter.analyze_module(source)
    assert result.type_links.receiver_members
    payload = encode_module_result(result, CacheMetadata(adapter.identity, "resolver"))
    assert decode_module_result(payload).value == result
