from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_COMMIT = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")
_ROLLBACK = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.rollback")
_JOURNAL = SymbolId("app.api.Journal.commit")


def _refs(body: str, *, extra: str = "", prefix: str = "") -> list[SymbolRef]:
    snapshot = analyze(
        make_source("app/db.py", "from sqlalchemy.ext.asyncio import AsyncSession as Db"),
        make_source("app/public.py", "from .db import Db"),
        make_source(
            "app/api.py",
            "from app.public import Db\n"
            "class Journal:\n    async def commit(self): pass\n"
            + prefix
            + f"\nasync def run(s: Db, journal: Journal, flag{extra}):\n"
            + indent(body, "    "),
        ),
    )
    assert not snapshot.issues
    return [
        call.ref
        for call in snapshot.modules[ModuleId("app.api")].calls
        if call.ref.symbol != SymbolId("builtins.getattr")
    ]


@pytest.mark.parametrize(
    "body",
    [
        "await getattr(s, 'commit')()",
        "import builtins\nawait builtins.getattr(s, 'commit')()",
        "from builtins import getattr as fetch\nawait fetch(s, 'commit')()",
        "save = getattr(s, 'commit')\ns = journal\nawait save()",
        "save: object = getattr(s, 'commit')\nuse = save\nawait use()",
    ],
)
def test_literal_builtin_getattr_preserves_the_bound_receiver(body: str) -> None:
    (ref,) = _refs(body)
    assert ref.symbol == _COMMIT


def test_unknown_default_and_branch_are_not_definite_violations() -> None:
    refs = _refs(
        "await getattr(s, 'commit', fallback)()\n"
        "save = getattr(s, 'rollback')\n"
        "if flag: save = fallback\n"
        "await save()\n"
        "await getattr(journal, 'commit', s.rollback)()"
    )
    assert refs[0].state is ResolutionState.CONDITIONAL and refs[0].candidates == (_COMMIT,)
    assert refs[1].state is ResolutionState.CONDITIONAL and refs[1].candidates == (_ROLLBACK,)
    assert refs[2].state is ResolutionState.AMBIGUOUS
    assert refs[2].candidates == (_JOURNAL, _ROLLBACK)


def test_conditional_receiver_stays_ambiguous_and_reassignment_invalidates_capture() -> None:
    refs = _refs(
        "if flag: s = journal\n"
        "save = getattr(s, 'commit')\nawait save()\n"
        "save = journal.commit\nawait save()"
    )
    assert refs[0].state is ResolutionState.AMBIGUOUS
    assert refs[0].candidates == (_JOURNAL, _COMMIT)
    assert refs[1].symbol == _JOURNAL


@pytest.mark.parametrize(
    "body, extra",
    [
        ("await getattr(s, 'commit')()", ", getattr"),
        ("from vendor import getattr\nawait getattr(s, 'commit')()", ""),
        ("await getattr(s, key)()", ", key"),
        ("await getattr(s, 'other.commit')()", ""),
        ("await getattr(s, 'commit', *extras)()", ", extras"),
        ("await getattr(journal, 'commit')()", ""),
        ("await getattr(raw, 'commit')()", ", raw"),
        ("save = getattr(s, 'commit')", ""),
        ("getattr(s, 'commit')", ""),
    ],
)
def test_dynamic_lookups_shadowed_names_and_unused_values_do_not_become_calls(
    body: str,
    extra: str,
) -> None:
    for ref in _refs(body, extra=extra):
        assert ref.symbol != _COMMIT and _COMMIT not in ref.candidates
