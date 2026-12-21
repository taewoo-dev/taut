"""Resolve standard builtin calls without promoting uncertain shadows."""

from __future__ import annotations

import builtins

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.python.known_types import BUILTIN_CALLABLES
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId


def _target(body: str) -> SymbolRef:
    snapshot = analyze(make_source("app/check.py", body))
    (call,) = snapshot.modules[ModuleId("app.check")].calls
    return call.ref


def test_builtin_catalog_only_contains_callable_builtin_names() -> None:
    assert all(callable(getattr(builtins, name)) for name in BUILTIN_CALLABLES)


@pytest.mark.parametrize("name", ["isinstance", "ValueError", "next", "sorted", "any", "open"])
def test_builtin_identity_and_lexical_precedence(name: str) -> None:
    assert _target(f"def f(): return {name}()").symbol == SymbolId(f"builtins.{name}")
    shadowed = _target(f"def f({name}): return {name}()")
    assert shadowed.symbol == SymbolId(f"app.check.f.{name}")
    imported = _target(f"from vendor import {name}\n{name}()")
    assert imported.symbol == SymbolId(f"vendor.{name}")
    late = _target(f"def f(): return {name}()\ndef {name}(): pass")
    assert late.symbol == SymbolId(f"app.check.{name}")


@pytest.mark.parametrize(
    "source",
    [
        "def f():\n    sorted()\n    sorted = item",
        "from vendor import *\nsorted()",
        "if flag:\n    from vendor import *\nsorted()",
        "def f(): return sorted()\nfrom vendor import *",
    ],
)
def test_unbound_locals_and_unknown_exports_cannot_prove_a_builtin(source: str) -> None:
    ref = _target(source)
    assert ref.state is not ResolutionState.RESOLVED
    assert ref.symbol is None


def test_late_closure_binding_resolves_to_the_outer_local() -> None:
    ref = _target("def f():\n    def inner(): sorted()\n    sorted = item")
    assert ref.symbol == SymbolId("app.check.f.sorted")
