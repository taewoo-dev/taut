from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.python.language_adapter import PythonAstAdapter
from taut.domain.facts import SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_IMPORT = "from sqlalchemy.ext.asyncio import AsyncSession as Db\nclass History: pass\n"
_COMMIT = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")
_HISTORY = SymbolId("app.factory.History.commit")


def _call(decl: str, expr: str = "get()") -> SymbolRef:
    result = analyze(
        make_source("app/factory.py", _IMPORT + decl),
        make_source("app/provider.py", "from .factory import make as get"),
        make_source(
            "app/api.py",
            "from .provider import get\nasync def run(value):\n"
            f"    item = {expr}\n    await item.commit()\n",
        ),
    )
    assert not result.issues
    return result.modules[ModuleId("app.api")].calls[-1].ref


@pytest.mark.parametrize(
    ("decl", "expr"),
    [
        ("def make(): return Db()", "get()"),
        ("def make():\n    creator = Db\n    return creator()", "get()"),
        ("def make():\n    db = Db()\n    alias = db\n    return alias", "get()"),
        ("def make():\n    src = Db\n    db = src()\n    src = History\n    return db", "get()"),
        ("def make(s: Db): return s", "get(value)"),
        ("def helper(): return Db()\ndef make(): return helper()", "get()"),
        ("def helper() -> Db: ...\ndef make(): return helper()", "get()"),
        ("async def helper(): return Db()\nasync def make(): return await helper()", "await get()"),
        ("class Box:\n    session: Db\ndef make(box: Box): return box.session", "get(value)"),
        (
            "class Box:\n    def acquire(self): return Db()\ndef make(): return Box().acquire()",
            "get()",
        ),
    ],
)
def test_unannotated_return_follows_proven_path_through_reexport(decl: str, expr: str) -> None:
    assert _call(decl, expr).symbol == _COMMIT


@pytest.mark.parametrize(
    "decl",
    [
        "def make():\n    item = Db()\n    item = unknown()\n    return item",
        "def make(): return Db()\nmake = external()",
        "def make(): return Db()\ndef make(): return unknown()",
        "def make():\n    if flag: return Db()\n    return unknown()",
        "def make():\n    if flag: return Db()",
        "def make():\n    yield Db()\n    return Db()",
        "@decorate\ndef make(): return Db()",
        "def make(): return make()",
        "def helper(): return make()\ndef make(): return helper()",
        "async def make(): return Db()",
        "async def helper(): return Db()\ndef make(): return helper()",
        "def make(): return unknown()",
    ],
)
def test_unproven_return_is_not_a_session(decl: str) -> None:
    assert _call(decl).symbol is None


def test_inference_preserves_explicit_and_reassigned_targets() -> None:
    assert _call("def make() -> History: return Db()").symbol == _HISTORY
    assert _call("def make():\n    x = Db()\n    x = History()\n    return x").symbol == _HISTORY
    mixed = _call("def make(item: Db | History): return item", "get(value)")
    assert mixed.symbol is None and set(mixed.candidates) == {_COMMIT, _HISTORY}


def test_only_stable_plain_classes_and_standard_dataclasses_are_constructors() -> None:
    module = make_source(
        "app/factory.py",
        """\
from dataclasses import dataclass as record
class Plain: pass
@record(frozen=True)
class Options: pass
class Derived(Plain): pass
class Dynamic:
    def __getattr__(self, key): return 0
class Meta(metaclass=external): pass
class Custom:
    def __new__(cls): return 0
@decorate
class Wrapped: pass
class Shadowed: pass
Shadowed = external
""",
    )
    links = PythonAstAdapter().analyze_module(module).type_links
    assert links.constructible == (SymbolId("app.factory.Plain"), SymbolId("app.factory.Options"))
