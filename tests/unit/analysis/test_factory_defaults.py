from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.analysis.module_cache import CacheMetadata, decode_module_result, encode_module_result
from taut.analysis.python.language_adapter import PythonAstAdapter
from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_DB = SymbolId("sqlalchemy.ext.asyncio.AsyncSession.commit")
_OTHER = SymbolId("app.source.Journal.commit")
_SOURCE = """
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any
from sqlalchemy.ext.asyncio import AsyncSession

class Journal: pass
Vendor = Callable[[], Any]

@asynccontextmanager
async def lease() -> AsyncIterator[AsyncSession]:
    yield resource
"""
_CLASS = """
from app.public import provide, Vendor
from collections.abc import Callable
from typing import Any
from dataclasses import dataclass as record

Factory = Callable[[], Any]

@record(frozen=True)
class Options:
    open_resource: Factory = provide
"""
_USE = "async with opts.open_resource() as current:\n    await current.commit()"


def _commit(body: str = _USE, *, classes: str = _CLASS, provider: str = _SOURCE) -> SymbolRef:
    snapshot = analyze(
        make_source("app/source.py", provider),
        make_source("app/public.py", "from .source import lease as provide, Vendor"),
        make_source("app/config.py", classes),
        make_source(
            "app/main.py",
            "from .config import Options\nasync def job(opts: Options):\n" + indent(body, "    "),
        ),
    )
    assert not snapshot.issues
    module = snapshot.modules[ModuleId("app.main")]
    (call,) = (c for c in module.calls if c.ref.written_name == "current.commit")
    assert any(
        ref.context.parent_fact_id == call.id and ref.ref == call.ref for ref in module.references
    )
    return call.ref


@pytest.mark.parametrize(
    "annotation",
    ["Factory", "Callable[[], Any]", "'Callable[..., Any]'", "Vendor"],
)
def test_injectable_manager_default_is_conditional_even_for_reexported_aliases(
    annotation: str,
) -> None:
    classes = _CLASS.replace(": Factory =", f": {annotation} =")
    ref = _commit(classes=classes)
    assert ref.state is ResolutionState.CONDITIONAL
    assert not ref.symbol and ref.candidates == (_DB,)


@pytest.mark.parametrize(
    "body",
    [
        "opts = Options()\n" + _USE,
        "opts = Options(other=value)\n" + _USE,
        "opts = Options(open_resource=other)\nopts = Options()\n" + _USE,
        _USE.replace("await current.commit()", "if current is not None: await current.commit()"),
        _USE.replace("opts.", "Options()."),
        "alias = opts\n" + _USE.replace("opts.", "alias."),
    ],
)
def test_even_reachable_default_does_not_prove_an_injected_receiver(body: str) -> None:
    ref = _commit(body)
    assert ref.state is ResolutionState.CONDITIONAL and ref.candidates == (_DB,)


@pytest.mark.parametrize(
    "prefix",
    [
        "opts = Options(open_resource=other)",
        "opts: Options = Options(open_resource=other)",
        "opts = Options(other)",
        "opts = Options(**options)",
        "opts.open_resource = other",
        "alias = opts\nalias.open_resource = other",
        "alias = opts = Options()\nalias.open_resource = other",
        "opts.open_resource = other\nopts = opts",
        "opts = unknown()",
    ],
)
def test_known_replacement_blocks_stale_manager_default(prefix: str) -> None:
    ref = _commit(prefix + "\n" + _USE)
    assert ref.symbol != _DB and _DB not in ref.candidates


@pytest.mark.parametrize(
    "classes",
    [
        _CLASS.replace("@record(frozen=True)\n", ""),
        _CLASS.replace("frozen=True", "init=False"),
        _CLASS.replace("from dataclasses", "from vendor"),
        _CLASS.replace("from typing", "from vendor"),
        _CLASS.replace("from collections.abc", "from vendor"),
        _CLASS.replace("Callable[[], Any]", "Callable[[int], Any]"),
        _CLASS.replace("Callable[[], Any]", "Callable[[], str]"),
        _CLASS + "    open_resource = unknown\n",
        _CLASS + "    open_resource: Factory = unknown()\n",
        _CLASS + "    def __init__(self): self.open_resource = other\n",
        _CLASS.replace("Factory = Callable", "provide = unknown()\nFactory = Callable"),
    ],
)
def test_lookalikes_are_not_dataclass_factory_evidence(classes: str) -> None:
    ref = _commit(classes=classes)
    assert ref.symbol != _DB and _DB not in ref.candidates


def test_later_local_manager_cannot_retarget_an_existing_field_default() -> None:
    classes = _CLASS.replace(": Factory = provide", ": Factory = local")
    manager = _SOURCE.replace("lease()", "local()")
    assert _commit(classes=manager + classes).candidates == (_DB,)
    ref = _commit(classes="def local(): return other()\n" + classes + manager)
    assert ref.symbol != _DB and _DB not in ref.candidates


def test_manager_protocol_and_entered_item_are_not_guessed() -> None:
    for provider, body in (
        (_SOURCE, _USE.replace("async with", "with")),
        (_SOURCE, _USE.replace("open_resource()", "open_resource(arg)")),
        (_SOURCE.replace("@asynccontextmanager", "@custom"), _USE),
        (_SOURCE.replace("yield resource", "return resource"), _USE),
        (_SOURCE, "current = opts.open_resource()\nawait current.commit()"),
    ):
        result = _commit(body, provider=provider)
        assert result.symbol != _DB and _DB not in result.candidates
    ref = _commit(provider=_SOURCE.replace("AsyncIterator[AsyncSession]", "AsyncIterator[Journal]"))
    assert ref.candidates == (_OTHER,)


def test_sync_provider_and_with_mode_are_matched() -> None:
    source = (
        _SOURCE.replace("asynccontextmanager", "contextmanager")
        .replace("AsyncIterator", "Iterator")
        .replace("async def", "def")
    )
    ref = _commit(_USE.replace("async with", "with"), provider=source)
    assert ref.state is ResolutionState.CONDITIONAL and ref.candidates == (_DB,)


def test_module_cache_preserves_supplier_and_unresolved_alias() -> None:
    adapter = PythonAstAdapter()
    module = adapter.analyze_module(
        make_source("app/config.py", _CLASS.replace(": Factory =", ": Vendor ="))
    )
    (item,) = module.type_links.factory_defaults
    assert item.provider == SymbolId("app.public.provide")
    assert item.annotation == SymbolId("app.public.Vendor")
    payload = encode_module_result(module, CacheMetadata(adapter.identity, "resolver"))
    assert decode_module_result(payload).value == module


@pytest.mark.parametrize(
    "update,expected",
    [
        ("", "httpx.AsyncClient.get"),
        ("wrapper.client = other", None),
        ("alias = wrapper\nalias.client = other", None),
        ("del wrapper.client", None),
    ],
)
def test_constructor_injection_preserves_declared_field_until_mutated(
    update: str, expected: str | None
) -> None:
    wrapper = make_source(
        "app/config.py",
        "from dataclasses import dataclass\nimport httpx\n"
        "@dataclass\nclass ClientBox:\n    client: httpx.AsyncClient\n",
    )
    use = make_source(
        "app/route.py",
        "from app.config import ClientBox\nimport httpx\n"
        "async def route(client: httpx.AsyncClient):\n"
        "    wrapper = ClientBox(client=client, **extras)\n"
        + indent(update, "    ")
        + "\n    await wrapper.client.get('/')\n",
    )
    calls = analyze(wrapper, use).modules[ModuleId("app.route")].calls
    (call,) = [c for c in calls if c.ref.written_name == "wrapper.client.get"]
    assert call.ref.symbol == (SymbolId(expected) if expected else None)
