from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.module_cache import CacheMetadata, decode_module_result, encode_module_result
from taut.analysis.python.language_adapter import PythonAstAdapter
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_PRELUDE = """\
from .deps import Db
class Journal: pass
"""
_HELPER = "async def complete(action):\n    await action()\n"
_DB = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")
_JOURNAL = SymbolId("app.api.Journal.commit")


def _refs(body: str, helper: str = _HELPER) -> list[SymbolRef]:
    text = (
        _PRELUDE
        + helper
        + "async def save(s: Db, h: Journal, flag, unknown):\n"
        + indent(body, "    ")
    )
    snapshot = analyze(
        make_source("app/api.py", text),
        make_source("app/deps.py", "from sqlalchemy.ext.asyncio import AsyncSession as Db"),
    )
    assert not snapshot.issues
    return [call.ref for call in snapshot.modules[ModuleId("app.api")].calls]


@pytest.mark.parametrize(
    "body",
    [
        "await complete(s.commit)",
        "await complete(action=s.commit)",
        "finish = s.commit\nawait complete(finish)",
        "await complete(s.commit)\nawait complete(s.commit)",
    ],
)
def test_callback_invocation_links_to_the_supplied_method(body: str) -> None:
    ref = _refs(body)[0]
    assert ref.written_name == "action"
    assert ref.symbol == _DB


def test_mixed_invocations_keep_both_candidates() -> None:
    ref = _refs("await complete(s.commit)\nawait complete(h.commit)")[0]
    assert ref.state is ResolutionState.AMBIGUOUS
    assert ref.candidates == (_JOURNAL, _DB)


@pytest.mark.parametrize(
    "body",
    [
        "if flag:\n    await complete(s.commit)",
        "await complete(s.commit)\nawait complete(unknown)",
    ],
)
def test_partial_invocation_evidence_is_conditional(body: str) -> None:
    ref = _refs(body)[0]
    assert ref.state is ResolutionState.CONDITIONAL
    assert ref.candidates == (_DB,)


@pytest.mark.parametrize(
    ("body", "helper"),
    [
        ("await complete(h.commit)", _HELPER),
        ("complete(s.commit)", _HELPER),
        ("await complete(s.commit)", "async def complete(action):\n    return action\n"),
        (
            "await complete(s.commit)",
            "async def complete(action):\n    action = safe\n    await action()\n",
        ),
        ("await complete(s.commit)", "async def complete(action):\n    action()\n"),
        ("await complete(s.commit)", "@decorator\n" + _HELPER),
        ("complete = unknown\nawait complete(s.commit)", _HELPER),
    ],
)
def test_unrelated_or_unexecuted_methods_never_become_transactions(body: str, helper: str) -> None:
    assert all(ref.symbol != _DB and _DB not in ref.candidates for ref in _refs(body, helper))


def test_callback_sites_round_trip_in_module_cache() -> None:
    source = make_source(
        "app/api.py", _PRELUDE + _HELPER + "async def save(s: Db): await complete(s.commit)"
    )
    adapter = PythonAstAdapter()
    raw = adapter.analyze_module(source)
    assert raw.type_links.callback_sites
    assert (
        decode_module_result(
            encode_module_result(raw, CacheMetadata(adapter.identity, "resolver"))
        ).value
        == raw
    )


def test_generator_creation_does_not_invoke_callback() -> None:
    refs = _refs("complete(s.commit)", "def complete(action):\n    yield action()\n")
    assert all(ref.symbol != _DB and _DB not in ref.candidates for ref in refs)


def test_conditional_invocation_is_not_reported_as_definite() -> None:
    helper = "async def complete(action):\n    if ready:\n        await action()\n"
    ref = _refs("await complete(s.commit)", helper)[0]
    assert ref.state is ResolutionState.CONDITIONAL
    assert ref.candidates == (_DB,)
