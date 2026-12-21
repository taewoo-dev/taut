from __future__ import annotations

import builtins

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.module_cache import CacheMetadata, decode_module_result, encode_module_result
from taut.analysis.python.known_types import supports_member
from taut.analysis.python.language_adapter import PythonAstAdapter
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_DB = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")


def _calls(source: str) -> list[SymbolRef]:
    snapshot = analyze(make_source("pkg/logic.py", source))
    assert not snapshot.issues
    return [call.ref for call in snapshot.modules[ModuleId("pkg.logic")].calls]


@pytest.mark.parametrize("name", ["dict", "list", "set", "frozenset", "tuple", "str", "bytes"])
def test_builtin_public_member_table_covers_real_methods(name: str) -> None:
    owner = SymbolId(f"builtins.{name}")
    assert all(
        supports_member(owner, method)
        for method in dir(getattr(builtins, name))
        if not method.startswith("_")
    )
    assert not supports_member(owner, "commit")


@pytest.mark.parametrize(
    "expression,symbol",
    [
        ("{}.get('key')", "dict.get"),
        ("{**data}.items()", "dict.items"),
        ("{i: i for i in seq}.values()", "dict.values"),
        ("[i for i in seq].append(1)", "list.append"),
        ("[*seq].extend(other)", "list.extend"),
        ("{i for i in seq}.add(1)", "set.add"),
        ("(1,).count(1)", "tuple.count"),
        ("'x'.strip().casefold().startswith('a')", "str.startswith"),
        ("f'{data}'.encode().decode().strip()", "str.strip"),
        ("b'ab'.split().append(b'c')", "list.append"),
        ("','.join(seq).lower()", "str.lower"),
        ("sorted(seq).reverse()", "list.reverse"),
        ("frozenset(seq).union(other)", "frozenset.union"),
    ],
)
def test_literal_and_standard_operation_receivers(expression: str, symbol: str) -> None:
    calls = _calls(f"def f(seq, other, data): return {expression}")
    assert calls[0].symbol == SymbolId("builtins." + symbol)


def test_collection_annotations_do_not_conflate_elements_or_abstract_types() -> None:
    refs = _calls("""
from collections.abc import Mapping
from typing import Dict, List, Set, Tuple
from sqlalchemy.ext.asyncio import AsyncSession as DB
Rows = List[DB]
def f(index: Dict[str, Rows], ids: Set[str], info: Mapping[str, DB], pair: Tuple[str, DB]):
    index.items()
    index['key'].append(value)
    index['key'][0].commit()
    ids.add('a')
    info.get('k')
    pair[1].commit()
    pair.count('x')
""")
    assert [ref.symbol for ref in refs] == [
        SymbolId("builtins.dict.items"),
        SymbolId("builtins.list.append"),
        _DB,
        SymbolId("builtins.set.add"),
        SymbolId("collections.abc.Mapping.get"),
        _DB,
        SymbolId("builtins.tuple.count"),
    ]


def test_variadic_arguments_have_real_collection_types_and_typed_items() -> None:
    refs = _calls("""
from sqlalchemy.ext.asyncio import AsyncSession as Db
def run(*args: Db, **kwargs: Db):
    args.count(other)
    args[0].commit()
    kwargs.keys()
    kwargs['session'].commit()
""")
    assert [ref.symbol for ref in refs] == [
        SymbolId("builtins.tuple.count"),
        _DB,
        SymbolId("builtins.dict.keys"),
        _DB,
    ]


@pytest.mark.parametrize(
    "body",
    [
        "from vendor import dict\ndef f(d: dict[str,str]): d.get('x')",
        "from vendor import List\ndef f(d: List[str]): d.append('x')",
        "def f(str): str().strip()",
        "def f(sorted): sorted(rows).append(row)",
        "def f(x):\n    d = {}\n    d = x\n    d.get('k')",
        "def f():\n    d = unknown()\n    d.get('k')",
        "def f(d: dict[str, str]): d.commit()",
        "def f(): [].commit()",
        "def f(): 's'.append('x')",
        "def f():\n    value = factory()\n    value.strip()",
        "from vendor import *\ndef f(x: list[str]): x.append('k')",
    ],
)
def test_shadowed_dynamic_and_invalid_methods_never_become_builtin_calls(body: str) -> None:
    for call in _calls(body):
        assert not call.symbol or not call.symbol.value.startswith("builtins.")


def test_mixed_collections_and_imported_types_keep_only_valid_candidates() -> None:
    snapshot = analyze(
        make_source("pkg/types.py", "Rows = list[str]"),
        make_source(
            "pkg/logic.py",
            "from pkg.types import Rows\n"
            "from sqlalchemy.ext.asyncio import AsyncSession as Db\n"
            "def f(a: Rows, b: Rows | Db):\n"
            "    a.append('x')\n    a.commit()\n    b.commit()",
        ),
    )
    refs = [call.ref for call in snapshot.modules[ModuleId("pkg.logic")].calls]
    assert refs[0].symbol == SymbolId("builtins.list.append")
    assert refs[1].state is ResolutionState.UNRESOLVED
    assert refs[2].state is ResolutionState.CONDITIONAL
    assert refs[2].candidates == (_DB,)


@pytest.mark.parametrize(
    "default,guarded,expected",
    [
        ("", False, ResolutionState.CONDITIONAL),
        ("", True, ResolutionState.RESOLVED),
        (", None", True, ResolutionState.RESOLVED),
        (", other", True, ResolutionState.CONDITIONAL),
        (", db", False, ResolutionState.RESOLVED),
        (", journal", True, ResolutionState.AMBIGUOUS),
    ],
)
def test_dictionary_lookup_preserves_missing_or_unknown_default(
    default: str, guarded: bool, expected: ResolutionState
) -> None:
    guard = "    if result is None: return\n" if guarded else ""
    ref = _calls(
        "from sqlalchemy.ext.asyncio import AsyncSession as Db\n"
        "class Journal: pass\n"
        "def f(items: dict[str, Db], db: Db, journal: Journal, other):\n"
        f"    result = items.get('x'{default})\n" + guard + "    result.commit()"
    )[-1]
    assert ref.state is expected
    assert ref.symbol == _DB if expected is ResolutionState.RESOLVED else _DB in ref.candidates


def test_original_methods_and_binding_relationships_survive_cache_roundtrip() -> None:
    source = make_source(
        "pkg/example.py",
        "def f():\n    index = {}\n    get = index.get\n    return get('name')",
    )
    adapter = PythonAstAdapter()
    result = adapter.analyze_module(source)
    assert result.facts.calls[-1].ref.symbol == SymbolId("builtins.dict.get")
    payload = encode_module_result(result, CacheMetadata(adapter.identity, "resolver"))
    assert decode_module_result(payload).value == result


@pytest.mark.parametrize(
    "initializer, expected",
    [
        ("Base.__init__(self)", True),
        ("Base.__init__(other)", False),
        ("Base.__init__(self)\n        Mixin.__init__(self)", False),
        ("if flag: Base.__init__(self)", False),
        ("Base.__init__(self)\n        self.ids = external()", False),
    ],
)
def test_explicit_initializer_only_transfers_instance_writes(
    initializer: str, expected: bool
) -> None:
    base = make_source(
        "pkg/base.py",
        "class Base:\n"
        "    unrelated: set[str]\n"
        "    def __init__(self):\n"
        "        self.ids: set[str] = set()\n",
    )
    concrete = make_source(
        "pkg/impl.py",
        "from pkg.base import Base\n"
        "class Concrete(Base, Mixin):\n"
        f"    def __init__(self):\n        {initializer}\n"
        "    def record(self):\n"
        "        self.ids.add(key)\n"
        "        self.unrelated.add(key)\n",
    )
    snapshot = analyze(base, concrete)
    refs = [
        call.ref
        for call in snapshot.modules[ModuleId("pkg.impl")].calls
        if call.ref.written_name.endswith(".add")
    ]
    added = SymbolId("builtins.set.add")
    assert (refs[0].symbol == added) is expected
    assert refs[1].symbol != added
