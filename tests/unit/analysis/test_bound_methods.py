from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.module_cache import CacheMetadata, decode_module_result, encode_module_result
from taut.analysis.python.language_adapter import PythonAstAdapter
from taut.analysis.type_links import TypeLinker
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId
from taut.domain.snapshot import AnalysisSnapshot

_SESSION = "sqlalchemy.ext.asyncio.AsyncSession"
_ROLLBACK = SymbolId(f"{_SESSION}.rollback")
_COMMIT = SymbolId(f"{_SESSION}.commit")
_DEPS = make_source(
    "app/deps.py",
    """\
from typing import Annotated
from sqlalchemy.ext.asyncio import AsyncSession
class History: pass
Db = Annotated[AsyncSession, "dependency"]
""",
)
_PUBLIC = make_source("app/public.py", "from .deps import Db as Session, History")
_API = ModuleId("app.api")


def _snapshot(body: str) -> AnalysisSnapshot:
    source = make_source(
        "app/api.py",
        "from .public import Session, History\n"
        "async def handle(s: Session, h: History, flag, unknown):\n" + indent(body, "    "),
    )
    result = analyze(_DEPS, _PUBLIC, source)
    assert not result.issues
    return result


def _invoke(body: str) -> SymbolRef:
    result = _snapshot(body + "\nawait undo()")
    return result.modules[_API].calls[-1].ref


@pytest.mark.parametrize(
    "body",
    [
        "undo = s.rollback",
        "undo = s.rollback\ns = h",
        "undo: Callable[[], None] = s.rollback",
        "from typing import Callable\nfirst: Callable = s.rollback\nundo = first",
        "undo = alias = s.rollback",
        "first = s.rollback\nsecond = first\nundo = second",
        "save, undo = s.commit, s.rollback",
        "if flag:\n    undo = s.rollback\nelse:\n    undo = s.rollback",
        "undo = s.rollback\nfor _ in unknown:\n    undo = s.rollback",
    ],
)
def test_variable_call_records_captured_receiver_and_local_binding(body: str) -> None:
    snapshot = _snapshot(body + "\nawait undo()")
    module = snapshot.modules[_API]
    call = module.calls[-1]
    assert call.ref.written_name == "undo"
    assert call.ref.symbol == _ROLLBACK
    use = next(
        edge
        for edge in snapshot.relations.use_edges
        if edge.occurrence_id == module.references[-1].id
    )
    assert use.ref == call.ref == module.references[-1].ref
    assert use.candidate_binding_ids
    assert all(
        binding.local_name == "undo"
        for binding in module.bindings
        if binding.id in use.candidate_binding_ids
    )


@pytest.mark.parametrize(
    "body",
    [
        "undo = h.rollback",
        "undo = s.rollback\nundo = h.rollback",
        "undo = s.rollback\nundo = unknown",
        "undo = s.rollback\nundo = unknown.rollback",
        "undo = s.rollback\ndel undo",
        "undo = s.rollback\ndef undo(): pass",
        "undo = s.rollback\nundo = lambda: None",
        "undo = s.rollback\nfor undo in unknown:\n    pass\nundo = h.rollback",
        "undo = s.rollback()",
        "undo = await s.rollback()",
        "undo = h.rollback if flag else h.rollback",
    ],
)
def test_reassignment_and_unrelated_receivers_do_not_inherit_method(body: str) -> None:
    ref = _invoke(body)
    assert ref.symbol != _ROLLBACK
    assert _ROLLBACK not in ref.candidates


@pytest.mark.parametrize(
    ("body", "candidates"),
    [
        ("if flag:\n    undo = s.rollback", (_ROLLBACK,)),
        ("undo = s.rollback\nif flag:\n    undo = unknown", (_ROLLBACK,)),
        ("undo = s.rollback if flag else s.commit", (_COMMIT, _ROLLBACK)),
        ("undo = s.rollback\nif flag:\n    undo = s.commit", (_COMMIT, _ROLLBACK)),
        ("undo = s.rollback\nfor _ in unknown:\n    undo = s.commit", (_COMMIT, _ROLLBACK)),
        (
            "undo = s.rollback if flag else h.commit",
            (SymbolId("app.deps.History.commit"), _ROLLBACK),
        ),
    ],
)
def test_uncertainty_preserves_each_owner_and_method_pair(
    body: str, candidates: tuple[SymbolId, ...]
) -> None:
    ref = _invoke(body)
    assert ref.candidates == candidates
    state = ResolutionState.AMBIGUOUS if len(candidates) > 1 else ResolutionState.CONDITIONAL
    assert ref.state is state


def test_nested_call_respects_parameter_shadowing() -> None:
    snapshot = _snapshot(
        """\
undo = s.rollback
async def closure():
    await undo()
async def shadow(undo):
    await undo()
"""
    )
    captured, other = snapshot.modules[_API].calls
    assert captured.ref.symbol == _ROLLBACK
    assert other.ref.symbol != _ROLLBACK


def test_cached_alias_relinks_without_changing_source_occurrence() -> None:
    adapter = PythonAstAdapter()
    linker = TypeLinker()
    source = make_source(
        "app/api.py",
        "from .public import Session\nasync def f(s: Session):\n"
        "    undo = s.rollback\n    await undo()",
    )
    raw = adapter.analyze_module(source)
    encoded = encode_module_result(raw, CacheMetadata(adapter.identity, "resolver"))
    cached = decode_module_result(encoded).value
    assert cached is not None and cached == raw
    public = adapter.analyze_module(_PUBLIC)
    deps = adapter.analyze_module(_DEPS)
    shadow = adapter.analyze_module(make_source("app/deps.py", "class Db: pass"))
    normal = linker.link((cached, public, deps))[0]
    assert linker.link((cached, public, deps))[0] is normal
    other = linker.link((cached, public, shadow))[0]
    assert normal.facts.calls[-1].id == other.facts.calls[-1].id
    assert normal.facts.calls[-1].ref.symbol == _ROLLBACK
    assert other.facts.calls[-1].ref.symbol == SymbolId("app.deps.Db.rollback")
    assert linker.link((cached, public, deps))[0] == normal
