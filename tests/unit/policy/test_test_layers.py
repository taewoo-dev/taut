from dataclasses import replace

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.configuration.code_conventions import CodeConventionPolicy
from taut.configuration.manifest import Role, Zone
from taut.domain.evaluations import RuleVerdict
from taut.domain.findings import Finding
from taut.domain.frozen import FrozenMap
from taut.domain.ids import RuleId, SymbolId
from taut.policy.engine import PolicyEngine, PolicyRunResult
from taut.policy.rules import builtin_rule_registry


def _run(
    files: dict[str, str], *, http: bool = False, approved_symbols: tuple[str, ...] = ()
) -> PolicyRunResult:
    policy = CodeConventionPolicy(
        test_fixture_allowed_roles=FrozenMap(
            {
                Role("unit"): frozenset({Role("unit"), Role("shared")}),
                Role("integration"): frozenset({Role("integration"), Role("shared"), Role("db")}),
                Role("api"): frozenset({Role("api"), Role("shared"), Role("db")}),
            }
        ),
    )
    if http:
        policy = replace(
            policy,
            raw_test_http_calls=(SymbolId("httpx.AsyncClient.get"),),
            test_http_fixture_roles=frozenset({Role("db")}),
            test_http_fixture_symbols=frozenset(SymbolId(s) for s in approved_symbols),
        )
    context = make_context(
        analyze(*(make_source(path, code) for path, code in files.items())),
        roles={
            "unit": ("tests/unit/**",),
            "integration": ("tests/integration/test*",),
            "api": ("tests/api/**",),
            "db": ("tests/integration/conftest.py",),
            "shared": ("tests/conftest.py",),
        },
        zones={"test": ("tests/**",)},
        code_policy=policy,
    )
    return PolicyEngine(builtin_rule_registry()).run(context)


def _findings(result: PolicyRunResult) -> list[Finding]:
    return [f for f in result.findings if f.rule_id == RuleId("TEST003")]


def test_test_layer_follows_indirect_fixture_chain() -> None:
    result = _run(
        {
            "tests/conftest.py": "import pytest\n@pytest.fixture\ndef wrapper(db): return db",
            "tests/integration/conftest.py": "import pytest\n@pytest.fixture\ndef db(): return 1",
            "tests/unit/test_x.py": "def test_x(wrapper): assert wrapper",
        }
    )
    # A fixture in a sibling directory must not leak into unit tests by name.
    assert not _findings(result)
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


@pytest.mark.parametrize("layer", ["integration", "api"])
def test_layers_allow_shared_fixtures(layer: str) -> None:
    result = _run(
        {
            "tests/conftest.py": "import pytest\n@pytest.fixture\ndef data(): return 1",
            f"tests/{layer}/test_x.py": "def test_x(data): assert data",
        }
    )
    assert not _findings(result)
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.PASS for e in result.evaluations
    )


def test_unit_fixture_override_does_not_borrow_http_approval_from_sibling() -> None:
    result = _run(
        {
            "tests/integration/conftest.py": "import pytest\n"
            "@pytest.fixture\ndef client(): return 1",
            "tests/unit/test_x.py": "import pytest\n"
            "import httpx\n@pytest.fixture\ndef client(): return 1\n"
            "async def test_x(client: httpx.AsyncClient): await client.get('/')",
        },
        http=True,
    )
    assert any(f.rule_id == RuleId("TEST002") for f in result.findings)


def test_autouse_and_named_fixture_are_resolved() -> None:
    result = _run(
        {
            "tests/conftest.py": "import pytest\n"
            "@pytest.fixture(name='data', autouse=True)\ndef source(): return 1",
            "tests/unit/test_x.py": "def test_x(): assert True",
        }
    )
    assert not _findings(result)
    assert not any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


@pytest.mark.parametrize(
    "body",
    [
        "def test_x(unknown): assert unknown",
        "def test_x(request): request.getfixturevalue(str(1))",
    ],
)
def test_unknown_requests_do_not_pass(body: str) -> None:
    result = _run({"tests/unit/test_x.py": body})
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_direct_parametrize_is_not_a_fixture() -> None:
    result = _run(
        {
            "tests/unit/test_x.py": "import pytest\n"
            "@pytest.mark.parametrize('value', [1, 2])\ndef test_x(value): assert value"
        }
    )
    assert not any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_test_zone_dependencies_require_explicit_activation() -> None:
    snapshot = analyze(
        make_source("tests/unit/test_x.py", "from tests.integration.helper import value"),
        make_source("tests/integration/helper.py", "value = 1"),
    )
    context = make_context(
        snapshot,
        roles={"unit": ("tests/unit/**",), "integration": ("tests/integration/**",)},
        zones={"test": ("tests/**",)},
        allowed_imports={"unit": frozenset({"unit"}), "integration": frozenset({"integration"})},
    )
    ordinary = PolicyEngine(builtin_rule_registry()).run(context)
    opted_in = PolicyEngine(builtin_rule_registry()).run(
        replace(
            context,
            policy=replace(
                context.policy,
                rule_zones=FrozenMap({RuleId("ARCH001"): frozenset({Zone("prod"), Zone("test")})}),
            ),
        )
    )
    assert not any(f.rule_id == RuleId("ARCH001") for f in ordinary.findings)
    assert any(f.rule_id == RuleId("ARCH001") for f in opted_in.findings)


@pytest.mark.parametrize(
    "test_body",
    [
        "def test_x(wrapper): assert wrapper",
        "@pytest.mark.usefixtures('wrapper')\ndef test_x(): assert True",
        "def test_x(request): assert request.getfixturevalue('wrapper')",
    ],
)
def test_forbidden_fixture_reports_transitive_path(test_body: str) -> None:
    snapshot = analyze(
        make_source("tests/conftest.py", "import pytest\n@pytest.fixture\ndef db(): return 1"),
        make_source(
            "tests/unit/test_x.py",
            "import pytest\n@pytest.fixture\ndef wrapper(db): return db\n" + test_body,
        ),
    )
    context = make_context(
        snapshot,
        roles={"db": ("tests/conftest.py",), "unit": ("tests/unit/**",)},
        zones={"test": ("tests/**",)},
        code_policy=CodeConventionPolicy(
            test_fixture_allowed_roles=FrozenMap({Role("unit"): frozenset({Role("unit")})})
        ),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    findings = _findings(result)
    assert len(findings) == 1
    assert "wrapper -> db" in str(dict(findings[0].arguments)["value"])


def test_autouse_forbidden_fixture_is_checked_without_parameter() -> None:
    context = make_context(
        analyze(
            make_source(
                "tests/conftest.py",
                "import pytest\n@pytest.fixture(autouse=True, name='db')\ndef database(): return 1",
            ),
            make_source("tests/unit/test_x.py", "def test_x(): assert True"),
        ),
        roles={"db": ("tests/conftest.py",), "unit": ("tests/unit/**",)},
        zones={"test": ("tests/**",)},
        code_policy=CodeConventionPolicy(
            test_fixture_allowed_roles=FrozenMap({Role("unit"): frozenset()})
        ),
    )
    assert len(_findings(PolicyEngine(builtin_rule_registry()).run(context))) == 1


def test_role_specific_call_ban_applies_in_test_zone() -> None:
    snapshot = analyze(
        make_source(
            "tests/unit/test_x.py",
            "import requests\ndef test_x(): requests.get('https://example.invalid')",
        )
    )
    context = make_context(
        snapshot,
        roles={"unit": ("tests/unit/**",)},
        zones={"test": ("tests/**",)},
        rule_zones={"BOUNDARY001": frozenset({"prod", "test"})},
        import_boundaries=(("unit-network", frozenset({"unit"}), (), ("requests.get",)),),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert any(f.rule_id == RuleId("BOUNDARY001") for f in result.findings)


@pytest.mark.parametrize(
    "source",
    [
        "import pytest\n@pytest.fixture(autouse=bool(1))\n"
        "def fx(): return 1\ndef test_x(): assert True",
        "import pytest\npytestmark = pytest.mark.usefixtures('db')\ndef test_x(): assert True",
        "import pytest\n@pytest.mark.parametrize('value', [1], indirect=True)\n"
        "def test_x(value): assert value",
        "class Base: pass\nclass TestChild(Base):\n    def test_x(self): assert True",
    ],
)
def test_unsupported_pytest_features_are_explicit(source: str) -> None:
    result = _run({"tests/unit/test_x.py": source})
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_class_fixture_visibility_does_not_leak_to_sibling_class() -> None:
    result = _run(
        {
            "tests/unit/test_x.py": """import pytest
class TestOne:
    @pytest.fixture
    def value(self):
        return 1
    def test_x(self, value):
        assert value
class TestTwo:
    def test_x(self, value):
        assert value
"""
        }
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_parent_conftest_plugin_registration_is_not_silently_ignored() -> None:
    result = _run(
        {
            "tests/conftest.py": "pytest_plugins = ['custom_plugin']",
            "tests/unit/test_x.py": "def test_x(): assert True",
        }
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_local_plugin_chain_and_async_fixture_are_checked() -> None:
    result = _run(
        {
            "tests/conftest.py": 'pytest_plugins = ["tests.integration.plugin"]',
            "tests/integration/plugin.py": 'pytest_plugins = "tests.integration.conftest"',
            "tests/integration/conftest.py": (
                "import pytest_asyncio\n@pytest_asyncio.fixture(autouse=True)\n"
                "async def db(): return 1"
            ),
            "tests/unit/test_x.py": "def test_x(): pass",
        }
    )
    assert len(_findings(result)) == 1


@pytest.mark.parametrize(
    "marker", ["pytest.mark.asyncio", "[pytest.mark.unit, pytest.mark.timeout(2)]"]
)
def test_ordinary_module_marks_do_not_hide_fixture_result(marker: str) -> None:
    result = _run(
        {"tests/unit/test_x.py": f"import pytest\npytestmark = {marker}\ndef test_x(): pass"}
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.PASS for e in result.evaluations
    )
    assert not any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_module_usefixtures_requests_plugin_fixture() -> None:
    result = _run(
        {
            "tests/conftest.py": 'pytest_plugins = "tests.integration.conftest"',
            "tests/integration/conftest.py": "import pytest\n@pytest.fixture\ndef db(): return 1",
            "tests/unit/test_x.py": (
                'import pytest\npytestmark = pytest.mark.usefixtures("db")\ndef test_x(): pass'
            ),
        }
    )
    assert len(_findings(result)) == 1


@pytest.mark.parametrize("plugins", ["load_plugins()", '["missing.plugin"]'])
def test_unknown_plugins_do_not_pass(plugins: str) -> None:
    result = _run(
        {
            "tests/conftest.py": f"pytest_plugins = {plugins}",
            "tests/unit/test_x.py": "def test_x(): pass",
        }
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_local_override_wins_over_plugin_fixture() -> None:
    result = _run(
        {
            "tests/conftest.py": 'pytest_plugins = "tests.integration.conftest"',
            "tests/integration/conftest.py": "import pytest\n@pytest.fixture\ndef data(): return 1",
            "tests/unit/test_x.py": (
                "import pytest\n@pytest.fixture\ndef data(): return 2\ndef test_x(data): pass"
            ),
        }
    )
    assert not _findings(result)


@pytest.mark.parametrize("argnames", ['("value", "other")', '["value", "other"]'])
def test_sequence_parametrization_names_are_values(argnames: str) -> None:
    result = _run(
        {
            "tests/unit/test_x.py": (
                f"import pytest\n@pytest.mark.parametrize({argnames}, [(1, 2)])\n"
                "def test_x(value, other): pass"
            )
        }
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.PASS for e in result.evaluations
    )


@pytest.mark.parametrize(
    "decorator",
    [
        'patch("some.module.function")',
        'patch.object(target, "function")',
        'patch("some.module.function", new=DEFAULT)',
    ],
)
def test_mock_injection_is_not_a_fixture(decorator: str) -> None:
    result = _run(
        {
            "tests/unit/test_x.py": (
                "from unittest.mock import patch, DEFAULT\n"
                f"@{decorator}\ndef test_x(mock_function, tmp_path): pass"
            )
        }
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.PASS for e in result.evaluations
    )


def test_explicit_mock_replacement_does_not_hide_fixture() -> None:
    result = _run(
        {
            "tests/unit/test_x.py": (
                "from unittest.mock import patch\n"
                '@patch("some.module.function", new=None)\ndef test_x(unknown_fixture): pass'
            )
        }
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


@pytest.mark.parametrize("indirect", ["True", '["data"]'])
def test_literal_indirect_parametrization_follows_fixture(indirect: str) -> None:
    result = _run(
        {
            "tests/conftest.py": 'pytest_plugins = "tests.integration.conftest"',
            "tests/integration/conftest.py": (
                "import pytest\n@pytest.fixture\ndef data(request): return request.param"
            ),
            "tests/unit/test_x.py": (
                "import pytest\n"
                f'@pytest.mark.parametrize("data", [1], indirect={indirect})\n'
                "def test_x(data): pass"
            ),
        }
    )
    assert len(_findings(result)) == 1


def test_plugin_cycles_terminate_and_fixture_remains_visible() -> None:
    result = _run(
        {
            "tests/conftest.py": 'pytest_plugins = "tests.integration.conftest"',
            "tests/integration/conftest.py": (
                'import pytest\npytest_plugins = "tests.conftest"\n'
                "@pytest.fixture\ndef data(): return 1"
            ),
            "tests/unit/test_x.py": "def test_x(data): pass",
        }
    )
    assert len(_findings(result)) == 1


def test_imported_autouse_fixture_is_not_silently_ignored() -> None:
    result = _run(
        {
            "tests/conftest.py": "from tests.integration.conftest import db",
            "tests/integration/conftest.py": (
                "import pytest\n@pytest.fixture(autouse=True)\ndef db(): return 1"
            ),
            "tests/unit/test_x.py": "def test_x(): pass",
        }
    )
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


@pytest.mark.parametrize(
    "declaration",
    [
        'pytest_plugins = []\npytest_plugins.append("hidden.plugin")',
        'if enabled:\n    pytest_plugins = "hidden.plugin"',
        "pytest_plugins = [42]",
    ],
)
def test_nonstatic_plugin_registration_does_not_pass(declaration: str) -> None:
    result = _run({"tests/conftest.py": declaration, "tests/unit/test_x.py": "def test_x(): pass"})
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


def test_ambiguous_plugin_fixture_is_not_arbitrarily_selected() -> None:
    result = _run(
        {
            "tests/conftest.py": (
                'pytest_plugins = ["tests.integration.conftest", "tests.integration.other"]'
            ),
            "tests/integration/conftest.py": "import pytest\n@pytest.fixture\ndef data(): return 1",
            "tests/integration/other.py": "import pytest\n@pytest.fixture\ndef data(): return 2",
            "tests/unit/test_x.py": "def test_x(data): pass",
        }
    )
    assert not _findings(result)
    assert any(
        e.rule_id == RuleId("TEST003") and e.verdict is RuleVerdict.INDETERMINATE
        for e in result.evaluations
    )


@pytest.mark.parametrize("approval", ["role", "symbol"])
@pytest.mark.parametrize("wrapper_approved", [False, True])
def test_http_approval_does_not_transfer_from_unrelated_fixture(
    approval: str,
    wrapper_approved: bool,
) -> None:
    fixture_path = "tests/integration/conftest.py" if approval == "role" else "tests/conftest.py"
    symbols = ["tests.conftest.approved_setup"] if approval == "symbol" else []
    if wrapper_approved:
        symbols.append("tests.api.test_x.client")
    files = {
        fixture_path: "import pytest\n@pytest.fixture\ndef approved_setup(): return None",
        "tests/api/test_x.py": (
            "import pytest\nimport httpx\n@pytest.fixture\n"
            "def client(approved_setup): return httpx.AsyncClient()\n"
            "async def test_x(client: httpx.AsyncClient): await client.get('/items')"
        ),
    }
    if approval == "role":
        files["tests/conftest.py"] = 'pytest_plugins = "tests.integration.conftest"'
    result = _run(files, http=True, approved_symbols=tuple(symbols))
    findings = [f for f in result.findings if f.rule_id == RuleId("TEST002")]
    assert len(findings) == (0 if wrapper_approved else 1)


@pytest.mark.parametrize("approval", ["role", "symbol"])
def test_direct_http_fixture_approval_remains_valid(approval: str) -> None:
    fixture_path = "tests/integration/conftest.py" if approval == "role" else "tests/conftest.py"
    files = {
        fixture_path: (
            "import pytest\nimport httpx\n@pytest.fixture(name='client')\n"
            "def make_client(): return httpx.AsyncClient()"
        ),
        "tests/api/test_x.py": (
            "import httpx\nasync def test_x(client: httpx.AsyncClient): await client.get('/items')"
        ),
    }
    if approval == "role":
        files["tests/conftest.py"] = 'pytest_plugins = "tests.integration.conftest"'
    symbols = ("tests.conftest.make_client",) if approval == "symbol" else ()
    result = _run(files, http=True, approved_symbols=symbols)
    assert not [f for f in result.findings if f.rule_id == RuleId("TEST002")]
