from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_DB = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.rollback")
_LOG = SymbolId("app.deps.Journal.rollback")
_HEADER = """\
from .deps import Db, Journal

async def handle(s: Db, j: Journal, flag, unknown):
"""
_CLOSURE = "async def inner():\n    await s.rollback()\n"


def _method(body: str) -> SymbolRef:
    snapshot = analyze(
        make_source("app/api.py", _HEADER + indent(body, "    ")),
        make_source(
            "app/deps.py",
            "from sqlalchemy.ext.asyncio import AsyncSession as Db\nclass Journal: pass",
        ),
    )
    assert not snapshot.issues
    calls = snapshot.modules[ModuleId("app.api")].calls
    (method,) = [call.ref for call in calls if call.ref.written_name.endswith("rollback")]
    return method


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("await inner()\ns = j", _DB),
        ("s = j\nawait inner()", _LOG),
        ("s = j\nawait inner()\ns = unknown", _LOG),
        ("original = s\ns = j\nawait inner()\ns = original", _LOG),
        ("original = s\ns = j\ns = original\nawait inner()\ns = j", _DB),
        ("await inner()\nawait inner()\ns = j", _DB),
        ("if flag:\n    s = j\nelse:\n    await inner()", _DB),
        ("if flag:\n    s = j\n    await inner()", _LOG),
        ("pending = inner()\ns = j\nawait pending", _LOG),
    ],
)
def test_nested_receiver_uses_binding_at_direct_invocation(body: str, expected: SymbolId) -> None:
    assert _method(_CLOSURE + body).symbol == expected


@pytest.mark.parametrize(
    "body",
    [
        "await inner()\ns = j\nawait inner()",
        "if flag:\n    s = j\nawait inner()",
        "if flag:\n    await inner()\nelse:\n    s = j\n    await inner()",
        "await inner()\ns = j\nreturn inner",
    ],
)
def test_conflicting_invocations_keep_receiver_candidates(body: str) -> None:
    ref = _method(_CLOSURE + body)
    assert ref.state is ResolutionState.AMBIGUOUS
    assert ref.candidates == (_LOG, _DB)


def test_unknown_receiver_at_second_invocation_does_not_erase_first_call() -> None:
    ref = _method(_CLOSURE + "await inner()\ns = unknown\nawait inner()")
    assert ref.state is ResolutionState.CONDITIONAL
    assert ref.candidates == (_DB,)


def test_sync_nested_receiver_is_captured_at_call() -> None:
    body = "def inner():\n    s.rollback()\ninner()\ns = j"
    assert _method(body).symbol == _DB


def test_parameter_shadowing_does_not_read_enclosing_cell() -> None:
    body = "async def inner(s: Journal):\n    await s.rollback()\nawait inner(j)"
    assert _method(body).symbol == _LOG


def test_captured_bound_method_keeps_original_target() -> None:
    body = "undo = s.rollback\nasync def inner():\n    await undo()\nawait inner()\nundo = unknown"
    snapshot = analyze(
        make_source("app/api.py", _HEADER + indent(body, "    ")),
        make_source("app/deps.py", "from sqlalchemy.ext.asyncio import AsyncSession as Db"),
    )
    method, _ = snapshot.modules[ModuleId("app.api")].calls
    assert method.ref.symbol == _DB
