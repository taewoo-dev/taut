"""HTTP helpers require evidence for every statically visible caller."""

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.configuration.code_conventions import CodeConventionPolicy
from taut.configuration.manifest import Role
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.incremental import ChangeSet, ImpactGraph
from taut.policy.context import PolicyContext
from taut.policy.engine import PolicyEngine, PolicyRunResult
from taut.policy.rules import builtin_rule_registry

_REGISTRY = "from tests.fixtures.clients import async_client as async_client\n"
_HELPER = """class Client:
    @staticmethod
    async def fetch(client: httpx.AsyncClient):
        return await client.get('/')
"""
_TEST = """@pytest.mark.parametrize('other', ['slow'])
async def test_probe(async_client: httpx.AsyncClient, other):
    await asyncio.create_task(Client.fetch(async_client))
"""


def _context(test: str = _TEST, helper: str = _HELPER, registry: str = _REGISTRY) -> PolicyContext:
    files = {
        "tests/conftest.py": 'pytest_plugins = ("tests.fixtures.registry",)',
        "tests/fixtures/clients.py": "from pytest_asyncio import fixture\n"
        "@fixture\nasync def async_client(): yield None\n"
        "@fixture\nasync def client(): yield None",
        "tests/fixtures/registry.py": registry,
        "tests/client.py": "import httpx\n" + helper,
        "tests/test_x.py": "import httpx, pytest, asyncio\n"
        "from tests.client import Client\n" + test,
    }
    return make_context(
        analyze(*(make_source(path, code) for path, code in files.items())),
        roles={
            "test": (
                "tests/conftest.py",
                "tests/fixtures/registry.py",
                "tests/client.py",
                "tests/test_x.py",
            ),
            "approved": ("tests/fixtures/clients.py",),
        },
        zones={"test": ("tests/**",)},
        code_policy=CodeConventionPolicy(
            raw_test_http_calls=(SymbolId("httpx.AsyncClient.get"),),
            test_http_fixture_roles=frozenset({Role("approved")}),
        ),
    )


def _count(result: PolicyRunResult) -> int:
    return sum(f.rule_id == RuleId("TEST002") for f in result.findings)


def test_static_forwarding_from_explicit_plugin_export() -> None:
    context = _context(
        _TEST + "async def test_more(async_client): await Client.fetch(client=async_client)"
    )
    assert _count(PolicyEngine(builtin_rule_registry()).run(context)) == 0


def test_keyword_only_helper_receives_reexported_alias() -> None:
    context = _context(
        "from tests.client import fetch\nasync def test_x(api): await fetch(client=api)",
        "async def fetch(*, client: httpx.AsyncClient): return await client.get('/')",
        "from tests.fixtures.clients import async_client as api",
    )
    assert _count(PolicyEngine(builtin_rule_registry()).run(context)) == 0


@pytest.mark.parametrize(
    "extra",
    [
        "async def test_more(other): await Client.fetch(other)",
        "async def test_more(): await Client.fetch(make_client())",
        "async def test_more(async_client=None): await Client.fetch(async_client)",
        "async def test_more(async_client): await Client.fetch(*[async_client])",
        "async def test_more(async_client): await Client.fetch(**dict(client=async_client))",
        "async def test_more(async_client):\n    async_client = other\n"
        "    await Client.fetch(async_client)",
        "async def wrapper(async_client): await Client.fetch(async_client)",
        "callback = Client.fetch",
        "alias = Client\nalias.fetch(other)",
        "Client().fetch(other)",
        "Client.fetch(async_client)",
        "test_probe(other, 'slow')",
        "pytestmark = pytest.mark.parametrize('async_client', [object()])",
        "@pytest.mark.parametrize('async_client', [object()])\n"
        "async def test_more(async_client): await Client.fetch(async_client)",
        "@pytest.fixture\ndef async_client(): return object()",
    ],
)
def test_one_unproven_caller_prevents_exemption(extra: str) -> None:
    context = _context(_TEST + extra)
    assert _count(PolicyEngine(builtin_rule_registry()).run(context)) == 1


@pytest.mark.parametrize(
    "registry",
    [
        "if enabled:\n    " + _REGISTRY,
        _REGISTRY + "async_client = other",
        _REGISTRY + "from tests.fixtures.clients import client as async_client",
        "",
    ],
)
def test_export_must_be_unique_and_unconditional(registry: str) -> None:
    assert _count(PolicyEngine(builtin_rule_registry()).run(_context(registry=registry))) == 1


def test_parameter_name_alone_never_approves_helper() -> None:
    registry = _REGISTRY + "from tests.fixtures.clients import client"
    context = _context("", registry=registry)
    assert _count(PolicyEngine(builtin_rule_registry()).run(context)) == 1


@pytest.mark.parametrize(
    "helper",
    [
        _HELPER.replace("return await", "client = httpx.AsyncClient()\n        return await"),
        _HELPER.replace("@staticmethod", "@custom"),
        "@wrapped\nasync def fetch(client: httpx.AsyncClient): return await client.get('/')",
    ],
)
def test_modified_or_wrapped_helper_cannot_transfer_approval(helper: str) -> None:
    assert _count(PolicyEngine(builtin_rule_registry()).run(_context(helper=helper))) == 1


def test_incremental_caller_edit_rechecks_unchanged_helper_both_ways() -> None:
    approved = _context()
    mixed = _context(_TEST + "async def test_more(other): await Client.fetch(other)")
    engine = PolicyEngine(builtin_rule_registry())
    edits = ChangeSet(frozenset(), frozenset({ModuleId("tests.test_x")}), frozenset())
    for old, new, expected in ((approved, mixed, 1), (mixed, approved, 0)):
        result = engine.run_incremental(
            new, old, engine.run_tracked(old), edits, ImpactGraph(edits.touched)
        )
        assert result.result == engine.run(new)
        assert _count(result.result) == expected
