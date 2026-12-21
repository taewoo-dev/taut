from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import CallFact, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_IMPORT = """\
from typing import Any, Callable, TYPE_CHECKING, Optional, TypeAlias
from collections.abc import Awaitable, Coroutine
if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession as Db
class History: pass
"""
_COMMIT = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")


def _calls(
    annotation: str, body: str, declarations: str = "", external: str = ""
) -> tuple[CallFact, ...]:
    result = analyze(
        make_source("app/factory.py", _IMPORT + external),
        make_source("app/public.py", "from .factory import Factory as Provider"),
        make_source(
            "app/api.py",
            _IMPORT
            + declarations
            + f"\nasync def invoke(factory: {annotation}, other, flag):\n"
            + indent(body, "    "),
        ),
    )
    assert not result.issues
    return result.modules[ModuleId("app.api")].calls


def _commit(calls: tuple[CallFact, ...]) -> SymbolRef:
    return next(call.ref for call in calls if call.ref.written_name.endswith(".commit"))


@pytest.mark.parametrize(
    ("annotation", "body", "decl"),
    [
        ("Callable[[], Db]", "await factory().commit()", ""),
        ("Callable[..., Db]", "item = factory(flag)\nawait item.commit()", ""),
        ("Callable[[bool], Db]", "alias = factory\nitem = alias(flag)\nawait item.commit()", ""),
        ("Callable[[], Awaitable[Db]]", "item = await factory()\nawait item.commit()", ""),
        ("Callable[[], Coroutine[Any, Any, Db]]", "await (await factory()).commit()", ""),
        ("Callable[[], Db] | None", "if factory is not None:\n    await factory().commit()", ""),
        ("Callable[[], Optional[Db]]", "item = factory()\nif item:\n    await item.commit()", ""),
        ("Factory", "await factory().commit()", "Factory = Callable[[], Db]"),
        ("Factory", "await factory().commit()", "type Factory = Callable[[], Db]"),
        ("Factory", "await factory().commit()", "Factory: TypeAlias = Callable[[], Db]"),
        (
            "Factory",
            "await factory().commit()",
            "if TYPE_CHECKING:\n    Factory = Callable[[], Db]",
        ),
        ("Box", "await factory.source().commit()", "class Box:\n    source: Callable[[], Db]"),
    ],
)
def test_callable_result_does_not_replace_implementation(
    annotation: str, body: str, decl: str
) -> None:
    calls = _calls(annotation, body, decl)
    assert _commit(calls).symbol == _COMMIT
    assert all(call.ref.symbol != SymbolId("sqlalchemy.ext.asyncio.AsyncSession") for call in calls)


@pytest.mark.parametrize(
    ("annotation", "body", "declarations"),
    [
        ("Callable[[], Any]", "factory().commit()", ""),
        ("Callable[[], object]", "factory().commit()", ""),
        ("Callable[[], Awaitable[Db]]", "factory().commit()", ""),
        ("Callable[[], Db]", "(await factory()).commit()", ""),
        ("Callable[[], Db]", "factory = other\nfactory().commit()", ""),
        ("Callable[[], Db]", "if flag:\n    factory = other\nfactory().commit()", ""),
        ("Callable[[], Db]", "factory().commit()", "class Callable: pass"),
        ("History", "factory().commit()", ""),
        (
            "Box",
            "factory.source = other\nfactory.source().commit()",
            "class Box:\n    source: Callable[[], Db]",
        ),
    ],
)
def test_wrong_mode_shadowing_and_reassignment(
    annotation: str, body: str, declarations: str
) -> None:
    assert _commit(_calls(annotation, body, declarations)).symbol is None


@pytest.mark.parametrize("annotation", ["Optional[Callable[[], Db]]", "Callable[[], Db | None]"])
def test_optional_remains_a_candidate(annotation: str) -> None:
    result = _commit(_calls(annotation, "factory().commit()"))
    assert result.symbol is None and result.candidates == (_COMMIT,)


@pytest.mark.parametrize(
    ("external", "expr"),
    [
        ("type Factory = Callable[[], Db]", "factory()"),
        ("class Factory:\n    source: Callable[[], Db]", "factory.source()"),
        (
            "from typing import Protocol\n"
            "class Factory(Protocol):\n    def __call__(self) -> Db: ...",
            "factory()",
        ),
    ],
)
def test_reexported_callable_contract(external: str, expr: str) -> None:
    result = _calls(
        "Provider", f"item = {expr}\nawait item.commit()", "from .public import Provider", external
    )
    assert _commit(result).symbol == _COMMIT


def test_mutation_invalidates_field_without_retargeting_previously_captured_callable() -> None:
    decl = "class Box:\n    source: Callable[[], Db]"
    stale = "alias = factory\nalias.source = other\nx = factory.source\nx().commit()"
    saved = "x = factory.source\nfactory.source = other\nx().commit()"
    assert _commit(_calls("Box", stale, decl)).symbol is None
    assert _commit(_calls("Box", saved, decl)).symbol == _COMMIT
    body = "alias = factory\nalias.source = other\nfactory.source().commit()"
    external = "class Factory:\n    source: Callable[[], Db]"
    assert (
        _commit(_calls("Provider", body, "from .public import Provider", external)).symbol is None
    )
