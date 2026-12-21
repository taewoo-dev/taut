from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_source

from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId


def _post(source: str) -> SymbolRef:
    result = analyze(make_source("app/service.py", source))
    assert not result.issues
    calls = result.modules[ModuleId("app.service")].calls
    (post,) = [c.ref for c in calls if c.ref.written_name.endswith(".post")]
    return post


@pytest.mark.parametrize(
    "declaration,ctor,owner",
    [
        ("import httpx as net", "net.AsyncClient", "httpx.AsyncClient"),
        ("from httpx import Client as HTTP", "HTTP", "httpx.Client"),
        ("import requests", "requests.Session", "requests.Session"),
        ("from requests.sessions import Session", "Session", "requests.sessions.Session"),
    ],
)
def test_link_constructor_after_resolving_initializer_body(
    declaration: str, ctor: str, owner: str
) -> None:
    ref = _post(f"""
{declaration}
class Service:
    def send(self, url):
        client = self._client
        return client.post(url)

    def __init__(self, timeout):
        self.timeout = timeout
        self._client = {ctor}()
""")
    assert ref.state is ResolutionState.RESOLVED
    assert ref.symbol == SymbolId(f"{owner}.post")


@pytest.mark.parametrize(
    "before,params,setup,other",
    [
        ("import httpx", ", httpx", "", ""),
        ("import httpx", "", "import vendor as httpx", ""),
        ("import httpx", "", "httpx = alternate", ""),
        ("import httpx", "", "if flag: httpx = alternate", ""),
        ("from typing import TYPE_CHECKING\nif TYPE_CHECKING: import httpx", "", "", ""),
        ("import httpx\nfrom vendor import *", "", "", ""),
        ("import httpx", "", "if flag: return", ""),
        ("import httpx", "", "", "def reset(self): self._client = other"),
        (
            "import httpx",
            "",
            "",
            "def reset(self):\n        alias = self\n        alias._client = other",
        ),
        ("import httpx", "", "", "def reset(self): del self._client"),
        ("import httpx", "", "", "def reset(self): setattr(self, name, other)"),
        ("import httpx", "", "", "def __getattribute__(self, name): return other"),
        ("import httpx", "", "", "def __init__(self): pass"),
        ("import httpx", "", "", "_client = descriptor"),
    ],
)
def test_unproven_field_or_constructor_does_not_identify_http(
    before: str, params: str, setup: str, other: str
) -> None:
    ref = _post(f"""
{before}
class Service:
    def __init__(self{params}):
        {setup}
        self._client = httpx.AsyncClient()
    {other}
    def send(self, url):
        return self._client.post(url)
""")
    assert not ref.symbol or not ref.symbol.value.startswith("httpx.")
    assert not ref.candidates
