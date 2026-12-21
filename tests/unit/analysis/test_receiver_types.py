from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.module_cache import CacheMetadata, decode_module_result, encode_module_result
from taut.analysis.python.language_adapter import PythonAstAdapter
from taut.domain.facts import ResolutionState
from taut.domain.ids import ModuleId, SymbolId

_SESSION = "sqlalchemy.ext.asyncio.AsyncSession"
_PRELUDE = """\
from typing import Annotated, TypeAlias
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import Depends

def db(): ...
Db = Annotated[AsyncSession, Depends(db)]
Alias = AsyncSession
"""


@pytest.mark.parametrize(
    ("declarations", "annotation"),
    [
        ("", "AsyncSession"),
        ("", "Annotated[AsyncSession, Depends(db)]"),
        ("", "Db"),
        ("", "Alias"),
        ("", "'Db'"),
        ("", "'Annotated[AsyncSession, Depends(db)]'"),
        ("", "Annotated['Db', Depends(db)]"),
        ("Alias2 = Annotated['AsyncSession', Depends(db)]", "Alias2"),
        ("import typing_extensions as t", "t.Annotated[Db, 'meta']"),
        ("from typing import Annotated as A", "A[Alias, 'meta']"),
        ("Alias2: TypeAlias = Db", "Alias2"),
        ("Alias2: TypeAlias = 'AsyncSession'", "Alias2"),
        ("type Session = Db", "Session"),
        ("type Session = Annotated[AsyncSession, Depends(db)]", "Session"),
        ("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    Session = Db", "Session"),
    ],
)
def test_fastapi_annotation_forms_preserve_type_and_database_methods(
    declarations: str, annotation: str
) -> None:
    module = analyze(
        make_source(
            "app/api.py",
            _PRELUDE
            + f"""
{declarations}

async def handle(session: {annotation}, stmt):
    await session.execute(stmt)
    await session.commit()
    await session.rollback()
""",
        )
    ).modules[ModuleId("app.api")]
    parameter = module.functions[-1].parameters[0]
    assert parameter.annotation is not None
    assert SymbolId(_SESSION) in parameter.annotation.symbols
    assert tuple(
        c.ref.symbol for c in module.calls if c.ref.written_name.startswith("session.")
    ) == tuple(SymbolId(f"{_SESSION}.{name}") for name in ("execute", "commit", "rollback"))


@pytest.mark.parametrize(
    ("declarations", "annotation"),
    [
        ("", "list[AsyncSession]"),
        ("", "AsyncSession | None"),
        ("", "Annotated[list[Db], Depends(db)]"),
        ("", "Annotated[History, AsyncSession]"),
        ("", "Annotated[AsyncSession]"),
        ("", "'malformed['"),
        ("", "'call()'"),
        ("", "'" + "a" * 1025 + "'"),
        ("from unrelated import Annotated", "Annotated[AsyncSession, Depends(db)]"),
        ("class Db: pass", "Db"),
        ("Db = History", "Db"),
        ("Db = 'AsyncSession'", "Db"),
        ("Db = 'AsyncSession' if debug else 'Db'", "Db"),
        ("del Db", "Db"),
        ("if debug:\n    Db = History", "Db"),
        ("type Db[T] = list[T]", "Db[AsyncSession]"),
    ],
)
def test_unrelated_receiver_with_same_method_never_becomes_a_session(
    declarations: str, annotation: str
) -> None:
    snapshot = analyze(
        make_source(
            "app/api.py",
            _PRELUDE
            + f"""
class History: pass
{declarations}
async def handle(session: {annotation}):
    await session.commit()
""",
        )
    )
    assert not snapshot.issues
    assert snapshot.modules[ModuleId("app.api")].calls[-1].ref.symbol != SymbolId(
        _SESSION + ".commit"
    )


def test_nested_scopes_rebinding_and_branch_joins() -> None:
    module = analyze(
        make_source(
            "app/api.py",
            _PRELUDE
            + """
class History: pass

async def handle(session: Db, flag):
    shadow: Db = session
    await shadow.commit()
    if flag:
        shadow = History()
    else:
        await shadow.rollback()
    await shadow.commit()
    session = History()
    await session.rollback()

def local(Db):
    def nested(session: Db):
        session.commit()
""",
        )
    ).modules[ModuleId("app.api")]
    calls = [c.ref for c in module.calls if c.ref.written_name.endswith(("commit", "rollback"))]
    assert calls[0].symbol == SymbolId(_SESSION + ".commit")
    assert calls[1].symbol == SymbolId(_SESSION + ".rollback")
    assert calls[2].state is not ResolutionState.RESOLVED
    assert calls[3].symbol == SymbolId("app.api.History.rollback")
    assert calls[4].symbol != SymbolId(_SESSION + ".commit")


def test_project_links_imported_aliases_only_in_type_positions() -> None:
    snapshot = analyze(
        make_source("app/deps.py", _PRELUDE),
        make_source("app/public.py", "from .deps import Db as PublicSession"),
        make_source(
            "app/api.py",
            """\
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from .public import PublicSession as Db
async def endpoint(session: Db):
    await session.execute(stmt)
""",
        ),
    )
    module = snapshot.modules[ModuleId("app.api")]
    call = module.calls[-1]
    assert call.ref.symbol == SymbolId(_SESSION + ".execute")
    annotation = module.functions[0].parameters[0].annotation
    assert annotation and SymbolId(_SESSION) in annotation.symbols
    ref = next(r for r in module.references if r.ref.written_name == "session.execute")
    use = next(u for u in snapshot.relations.use_edges if u.occurrence_id == ref.id)
    assert call.ref == ref.ref == use.ref


def test_reexport_cycle_is_not_a_concrete_session() -> None:
    snapshot = analyze(
        make_source("app/a.py", "from .b import Db"),
        make_source("app/b.py", "from .a import Db"),
        make_source("app/user.py", "from .a import Db\ndef f(x: Db): x.commit()"),
    )
    assert not snapshot.issues
    assert snapshot.modules[ModuleId("app.user")].calls[-1].ref.symbol != SymbolId(
        _SESSION + ".commit"
    )


def test_local_type_is_not_retroactively_rebound_as_imported_alias() -> None:
    module = analyze(
        make_source(
            "app/user.py",
            """\
from sqlalchemy.ext.asyncio import AsyncSession
class Db: pass
def local(x: Db):
    x.commit()
Db = AsyncSession
""",
        ),
    ).modules[ModuleId("app.user")]
    assert module.calls[0].ref.symbol == SymbolId("app.user.Db.commit")


def test_module_codec_retains_unlinked_type_evidence() -> None:
    adapter = PythonAstAdapter()
    result = adapter.analyze_module(
        make_source("app/user.py", "from .public import Db\ndef run(s: Db): s.commit()")
    )
    assert result.type_links.members and result.type_links.exports
    payload = encode_module_result(result, CacheMetadata(adapter.identity, "resolver"))
    assert decode_module_result(payload).value == result


def test_type_only_binding_does_not_override_local_type() -> None:
    snapshot = analyze(
        make_source(
            "app/user.py",
            """\
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession
    Db = AsyncSession
def use(x: Db):
    x.commit()

def outer():
    class Db: pass
    def inner(x: Db):
        x.commit()
""",
        )
    )
    calls = snapshot.modules[ModuleId("app.user")].calls
    assert calls[0].ref.symbol == SymbolId(_SESSION + ".commit")
    assert calls[1].ref.symbol == SymbolId("app.user.outer.Db.commit")


@pytest.mark.parametrize(
    "choice",
    [
        "if debug:\n    Db = History",
        "if debug:\n    Db = History\nelse:\n    Db = AsyncSession",
        "Db = AsyncSession if enabled else History",
        "if debug:\n    from sqlalchemy.ext.asyncio import AsyncSession as Db\n"
        "else:\n    Db = History",
    ],
)
def test_mixed_aliases_preserve_candidate_methods(choice: str) -> None:
    snapshot = analyze(
        make_source(
            "app/a.py",
            _PRELUDE
            + f"""
class History: pass
{choice}

async def run(s: Db):
    await s.rollback()
""",
        )
    )
    ref = snapshot.modules[ModuleId("app.a")].calls[-1].ref
    assert ref.state is ResolutionState.AMBIGUOUS
    assert ref.candidates == (SymbolId("app.a.History.rollback"), SymbolId(_SESSION + ".rollback"))


def test_aliased_wrapper_and_branch_dependent_receiver() -> None:
    module = analyze(
        make_source(
            "app/a.py",
            _PRELUDE
            + """
A = Annotated

def run(s: A[AsyncSession, 'db'], flag):
    s.commit()
    if flag:
        s = unknown()
    s.commit()
""",
        )
    ).modules[ModuleId("app.a")]
    before, after = [call.ref for call in module.calls if call.ref.written_name == "s.commit"]
    assert before.symbol == SymbolId(_SESSION + ".commit")
    assert after.state is ResolutionState.CONDITIONAL
    assert after.candidates == (before.symbol,)


def test_ambiguous_receivers_survive_serialization_and_project_linking() -> None:
    source = make_source(
        "app/db.py", _PRELUDE + "\nclass History: pass\nif flag:\n    Db = History"
    )
    adapter = PythonAstAdapter()
    result = adapter.analyze_module(source)
    payload = encode_module_result(result, CacheMetadata(adapter.identity, "resolver"))
    assert decode_module_result(payload).value == result
    snapshot = analyze(
        source, make_source("app/a.py", "from .db import Db\ndef f(s: Db): s.commit()")
    )
    ref = snapshot.modules[ModuleId("app.a")].calls[0].ref
    assert ref.state is ResolutionState.AMBIGUOUS
    assert ref.candidates == (SymbolId("app.db.History.commit"), SymbolId(_SESSION + ".commit"))


@pytest.mark.parametrize(
    ("public", "consumer"),
    [
        (
            "from .deps import Db\nif debug:\n    Db = History",
            "from .public import Db",
        ),
        (
            "from .deps import Db",
            "from .public import Db\nif debug:\n    Db = History",
        ),
    ],
)
def test_reexport_can_be_on_either_side_of_an_alias_join(public: str, consumer: str) -> None:
    snapshot = analyze(
        make_source("app/deps.py", _PRELUDE),
        make_source("app/history.py", "class History: pass"),
        make_source("app/public.py", "from .history import History\n" + public),
        make_source(
            "app/a.py",
            "from .history import History\n" + consumer + "\ndef f(s: Db): s.commit()",
        ),
    )
    ref = snapshot.modules[ModuleId("app.a")].calls[-1].ref
    assert ref.state is ResolutionState.AMBIGUOUS
    assert ref.candidates == (
        SymbolId("app.history.History.commit"),
        SymbolId(_SESSION + ".commit"),
    )


def test_linked_contexts_and_body_share_the_same_transaction_evidence() -> None:
    snapshot = analyze(
        make_source("app/deps.py", _PRELUDE),
        make_source(
            "app/a.py",
            """\
from .deps import Db
async def run(s: Db, flag):
    async with s.begin():
        await s.execute(stmt)
    if flag:
        s = unknown()
    await s.commit()
""",
        ),
    )
    begin, execute, _, commit = snapshot.modules[ModuleId("app.a")].calls
    assert begin.ref.symbol == SymbolId(_SESSION + ".begin")
    assert execute.enclosing_contexts == (begin.ref,)
    assert commit.ref.state is ResolutionState.CONDITIONAL
    assert commit.ref.candidates == (SymbolId(_SESSION + ".commit"),)


def test_later_runtime_declaration_supersedes_type_only_alias() -> None:
    snapshot = analyze(
        make_source(
            "app/types.py",
            """\
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession as Db
class Db: pass
def local(x: Db): x.commit()
""",
        ),
        make_source("app/api.py", "from .types import Db\ndef f(x: Db): x.commit()"),
    )
    for module in snapshot.modules.values():
        assert module.calls[-1].ref.symbol == SymbolId("app.types.Db.commit")


def test_type_checking_reexport_preserves_branch_evidence() -> None:
    snapshot = analyze(
        make_source(
            "app/types.py",
            """\
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession as Db
    if debug:
        from app.history import History as Db
""",
        ),
        make_source("app/api.py", "from .types import Db\ndef f(x: Db): x.commit()"),
    )
    ref = snapshot.modules[ModuleId("app.api")].calls[0].ref
    assert ref.state is ResolutionState.AMBIGUOUS
    assert ref.candidates == (
        SymbolId("app.history.History.commit"),
        SymbolId(_SESSION + ".commit"),
    )


def test_metadata_and_variadic_parameters_are_not_session_receivers() -> None:
    module = analyze(
        make_source(
            "app/api.py",
            _PRELUDE
            + """
class History: pass
def f(x: Annotated[History, AsyncSession], *args: Db, **kwargs: Db):
    x.commit()
    args.commit()
    kwargs.commit()
""",
        )
    ).modules[ModuleId("app.api")]
    annotation = module.functions[-1].parameters[0].annotation
    assert annotation and SymbolId(_SESSION) not in annotation.symbols
    assert not any(call.ref.symbol == SymbolId(_SESSION + ".commit") for call in module.calls)


def test_known_session_context_managers_provide_session_receivers() -> None:
    module = analyze(
        make_source(
            "app/a.py",
            """\
from sqlalchemy.orm import Session
from sqlalchemy.ext.asyncio import AsyncSession
async def run():
    with Session() as sync:
        sync.commit()
    async with AsyncSession() as db:
        await db.rollback()
""",
        )
    ).modules[ModuleId("app.a")]
    assert module.calls[1].ref.symbol == SymbolId("sqlalchemy.orm.Session.commit")
    assert module.calls[-1].ref.symbol == SymbolId(_SESSION + ".rollback")
