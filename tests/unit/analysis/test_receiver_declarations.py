from __future__ import annotations

from textwrap import indent

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId

_CLIENT = SymbolId("httpx.AsyncClient.post")
_BASE = """
import httpx
class Base:
    def __init__(self):
        self.client = httpx.AsyncClient()
"""


def _target(source: str, base: str = _BASE, suffix: str = ".post") -> SymbolRef:
    snapshot = analyze(make_source("app/base.py", base), make_source("app/example.py", source))
    assert not snapshot.issues
    calls = snapshot.modules[ModuleId("app.example")].calls
    (ref,) = [c.ref for c in calls if c.ref.written_name.endswith(suffix)]
    return ref


def test_super_after_direct_field_setup_carries_http_field_across_modules() -> None:
    call = _target("""
from .base import Base as Parent
class Client(Parent):
    def __init__(self, token, host):
        self.token, self.host = token, host
        super().__init__()
    async def run(self): return await self.client.post(self.host)
""")
    assert call.symbol == _CLIENT


@pytest.mark.parametrize(
    "body,expected",
    [
        ("self.key, self.client = key, client", True),
        ("self.key, self.client = client, key", False),
        ("self.key, self.client = provided", False),
        ("self.key, self.client = key, client\nself.client = other", False),
        ("if flag: self.key, self.client = key, client", False),
    ],
)
def test_parallel_injection_tracks_only_unconditional_typed_slots(
    body: str, expected: bool
) -> None:
    ref = _target(f"""
from httpx import AsyncClient
class Service:
    def __init__(self, key, client: AsyncClient):
{indent(body, "        ")}
    def send(self): self.client.post(url)
""")
    assert (ref.symbol == _CLIENT) is expected


@pytest.mark.parametrize(
    "bases,body,extra",
    [
        ("Base", "if flag: super().__init__()", ""),
        ("Base", "if flag: return\nsuper().__init__()", ""),
        ("Base", "super = other\nsuper().__init__()", ""),
        ("Base", "super().__init__()\nsuper().__init__()", ""),
        ("Base", "super().__init__()\nself.client = other", ""),
        ("Base", "super().__init__()", "def reset(self): setattr(self, field, other)"),
        ("Base", "super().__init__()", "def __getattr__(self, name): return other"),
        ("Base", "super().__init__()", "client = other"),
        ("Base", "super().__init__()", "def reset(self): self.client = other"),
        ("Base, Other", "super().__init__()", ""),
    ],
)
def test_unproven_delegation_or_changed_field_is_not_an_http_client(
    bases: str, body: str, extra: str
) -> None:
    ref = _target(f"""
from .base import Base
class Service({bases}):
    def __init__(self):
{indent(body, "        ")}
    {extra}
    def run(self): self.client.post(url)
""")
    assert ref.symbol != _CLIENT and _CLIENT not in ref.candidates


def test_known_constructed_field_and_local_method_have_separate_identities() -> None:
    source = """
from .base import Base
class Service:
    def __init__(self): self.transport = Base()
    def send(self): return self.route()
    def route(self): return self.transport.client.post(url)
"""
    assert _target(source).symbol == _CLIENT
    assert _target(source, suffix=".route").symbol == SymbolId("app.example.Service.route")


@pytest.mark.parametrize(
    "extra",
    [
        "def route(self): pass",
        "def reset(self): self.route = replacement",
        "def reset(self): setattr(self, key, replacement)",
        "def __getattribute__(self, name): return other",
        "route = other",
    ],
)
def test_method_dispatch_requires_a_unique_unshadowed_declaration(extra: str) -> None:
    ref = _target(
        f"""
class Service:
    def route(self): pass
    {extra}
    def run(self): self.route()
""",
        suffix=".route",
    )
    assert ref.symbol != SymbolId("app.example.Service.route")


def test_override_in_another_module_prevents_definite_dispatch() -> None:
    ref = _target(
        """
class Service:
    def route(self): pass
    def run(self): self.route()
""",
        "from .example import Service\nclass Child(Service):\n    def route(self): pass",
        ".route",
    )
    assert ref.state is ResolutionState.AMBIGUOUS
    assert set(ref.candidates) == {
        SymbolId("app.example.Service.route"),
        SymbolId("app.base.Child.route"),
    }


@pytest.mark.parametrize("guard", ["@custom", "@staticmethod", "@classmethod"])
def test_decorator_can_change_the_receiver(guard: str) -> None:
    ref = _target(
        f"""
class Service:
    def route(self): pass
    {guard}
    def run(self): self.route()
""",
        suffix=".route",
    )
    assert ref.symbol != SymbolId("app.example.Service.route")
