from __future__ import annotations

import ast
from contextlib import closing

from tests.utils.builders import analyze, make_source

from taut.analysis.contracts import ResolverSettings
from taut.analysis.python.adapter import PythonFactExtractor
from taut.analysis.python.scope_flow import BindingState
from taut.domain.facts import ImportIntent, ResolutionState
from taut.domain.ids import ModuleId, SymbolId
from taut.domain.relations import BindingKind


def test_branch_merge_visits_only_changed_names_across_many_scopes() -> None:
    class CountingExtractor(PythonFactExtractor):
        writes = 0

        def _write_binding(self, scope: SymbolId | None, name: str, state: BindingState) -> None:
            self.writes += 1
            super()._write_binding(scope, name, state)

    count = 100
    source = make_source(
        "app/many.py",
        "".join(
            f"def f{i}(x):\n    if x:\n        v = 1\n    else:\n        v = 2\n    return v\n"
            for i in range(count)
        ),
    )
    with closing(CountingExtractor(source, ResolverSettings())) as extractor:
        facts = extractor.extract(ast.parse(source.content))
        assert len(facts.functions) == count
        # Definition, parameter, two assignments, and one merged local per function.
        assert extractor.writes == count * 5


def test_sibling_branches_inherit_the_original_binding_after_multiple_nested_writes() -> None:
    source = make_source(
        "app/paths.py",
        """\
from first import run
if a:
    from overwritten import run
    if b:
        from left import run
    else:
        from right import run
else:
    run()
run()
""",
    )
    calls = analyze(source).modules[ModuleId("app.paths")].calls
    assert calls[0].ref.symbol == SymbolId("first.run")
    assert calls[1].ref.state is ResolutionState.AMBIGUOUS
    assert calls[1].ref.candidates == (
        SymbolId("first.run"),
        SymbolId("left.run"),
        SymbolId("right.run"),
    )


def test_nonlocal_and_global_changes_merge_in_their_own_scopes() -> None:
    source = make_source(
        "app/names.py",
        """\
from first import outer

def wrap():
    from second import local
    def act(flag):
        global outer
        nonlocal local
        if flag:
            from third import outer
            from fourth import local
        outer()
        local()
""",
    )
    calls = analyze(source).modules[ModuleId("app.names")].calls
    assert calls[0].ref.candidates == (SymbolId("first.outer"), SymbolId("third.outer"))
    assert calls[1].ref.candidates == (SymbolId("fourth.local"), SymbolId("second.local"))


def test_loop_else_retains_the_break_path_and_updates_the_zero_iteration_path() -> None:
    source = make_source(
        "app/loop.py",
        """\
from original import run
for item in items:
    from early import run
    if item:
        break
else:
    from complete import run
run()
""",
    )
    call = analyze(source).modules[ModuleId("app.loop")].calls[0]
    assert call.ref.candidates == (SymbolId("complete.run"), SymbolId("early.run"))


def test_lexical_return_collection_excludes_nested_declarations() -> None:
    source = make_source(
        "app/returns.py",
        """\
from provider import first, second, secret
def response(flag):
    def inner():
        return {"hidden": secret}
    if flag:
        return {"shared": first, "other": 1}
    return {"shared": second}
""",
    )
    outer, inner = analyze(source).modules[ModuleId("app.returns")].functions
    assert outer.returned_mapping_keys == ("shared",)
    assert outer.returned_symbols == (SymbolId("provider.first"), SymbolId("provider.second"))
    assert inner.returned_mapping_keys == ("hidden",)
    assert inner.returned_symbols == (SymbolId("provider.secret"),)


def test_optional_import_protection_stops_at_nested_scopes_and_handler_boundaries() -> None:
    source = make_source(
        "app/imports.py",
        """\
try:
    match tag:
        case 0:
            import external
    def late():
        import required
        try:
            import nested
        except ModuleNotFoundError:
            pass
except ImportError:
    import fallback
else:
    import loaded
finally:
    import cleanup
""",
    )
    imports = analyze(source).modules[ModuleId("app.imports")].imports
    assert {item.imported_name: item.intent for item in imports} == {
        "external": ImportIntent.OPTIONAL_DEPENDENCY,
        "required": ImportIntent.NORMAL,
        "nested": ImportIntent.OPTIONAL_DEPENDENCY,
        "fallback": ImportIntent.NORMAL,
        "loaded": ImportIntent.NORMAL,
        "cleanup": ImportIntent.NORMAL,
    }


def test_destructured_and_nested_targets_keep_their_binding_kinds() -> None:
    source = make_source(
        "app/targets.py",
        """\
async def run(items):
    async for first, *rest in items:
        async with acquire() as (left, right):
            values = [(saved := v) for k, v in rest for z in k]
""",
    )
    bindings = analyze(source).modules[ModuleId("app.targets")].bindings
    kinds = {item.local_name: item.kind for item in bindings}
    assert kinds["first"] == kinds["rest"] == BindingKind.LOOP
    assert kinds["left"] == kinds["right"] == BindingKind.WITH_ITEM
    assert kinds["values"] == BindingKind.ASSIGNMENT
    assert kinds["k"] == kinds["v"] == kinds["z"] == BindingKind.COMPREHENSION
    assert kinds["saved"] == BindingKind.WALRUS
