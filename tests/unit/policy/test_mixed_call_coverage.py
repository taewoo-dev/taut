"""Module-wide uncertainty must not conceal independent violations."""

from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.configuration.code_conventions import CodeConventionPolicy
from taut.configuration.effective_policy import BoundaryPolicy
from taut.configuration.manifest import Role
from taut.domain.evaluations import RuleVerdict
from taut.domain.ids import RuleId, SymbolId
from taut.policy.engine import PolicyEngine
from taut.policy.rule import RuleEvaluation
from taut.policy.rules import builtin_rule_registry

_CLIENT = (SymbolId("vendor.Client"),)
_ROLE = frozenset({Role("layer")})
_BOUNDARY = BoundaryPolicy(
    service_roles=_ROLE,
    adapter_roles=_ROLE,
    database_statement_calls=_CLIENT,
    dependency_injection_calls=_CLIENT,
    adapter_forbidden_calls=_CLIENT,
    external_client_constructors=_CLIENT,
    settings_constructors=_CLIENT,
    http_timeout_calls=_CLIENT,
    logged_external_calls=(SymbolId("vendor"),),
)

_RULES = (
    "ADAPTER001",
    "CONFIG001",
    "DEPENDS001",
    "HTTP001",
    "LOG001",
    "SEC001",
    "SERVICE001",
    "TEST002",
    "WIRING001",
)


def _run(rule: str, source: str) -> RuleEvaluation:
    test = rule == "TEST002"
    path = "tests/test_api.py" if test else "app/api.py"
    context = make_context(
        analyze(make_source(path, source)),
        roles={"layer": (path,)},
        zones={"test": ("tests/**",)} if test else None,
        boundary_policy=_BOUNDARY,
        code_policy=CodeConventionPolicy(
            raw_test_http_client_constructors=(SymbolId("httpx.AsyncClient"),),
        ),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    (evaluation,) = [e for e in result.evaluations if e.rule_id == RuleId(rule)]
    gaps = tuple(g.reason for g in result.coverage.gaps if g.rule_id == evaluation.rule_id)
    assert gaps == evaluation.coverage_gaps
    return evaluation


@pytest.mark.parametrize("rule", _RULES)
@pytest.mark.parametrize("uncertain_first", [False, True])
def test_confirmed_violation_survives_possible_matching_call(
    rule: str, uncertain_first: bool
) -> None:
    module, member = {
        "SEC001": ("os", "getenv"),
        "TEST002": ("httpx", "AsyncClient"),
    }.get(rule, ("vendor", "Client"))
    confirmed = f"import {module}\n{module}.{member}()\n"
    uncertain = f"if flag:\n    from {module} import {member} as maybe\nmaybe()\n"
    possible = _run(rule, uncertain)
    assert possible.verdict is RuleVerdict.INDETERMINATE
    assert not possible.findings
    assert possible.reason and possible.reason.code == "uncertain_symbol"
    baseline = _run(rule, confirmed)
    assert baseline.verdict is RuleVerdict.FAIL
    assert len(baseline.findings) == 1
    assert not baseline.coverage_gaps
    result = _run(rule, uncertain + confirmed if uncertain_first else confirmed + uncertain)
    assert result.verdict is RuleVerdict.FAIL
    assert [finding.fingerprint for finding in result.findings] == [
        baseline.findings[0].fingerprint
    ]
    assert [gap.code for gap in result.coverage_gaps] == ["uncertain_symbol"]


def test_dynamic_keywords_and_unknown_receiver_are_reported_independently() -> None:
    source = "import vendor\nvendor.Client(**options)\n"
    possible = _run("HTTP001", source)
    assert possible.verdict is RuleVerdict.INDETERMINATE
    assert possible.reason and possible.reason.code == "dynamic_keywords"
    result = _run(
        "HTTP001",
        source + "vendor.Client()\nif flag:\n    from vendor import Client as maybe\nmaybe()\n",
    )
    assert result.verdict is RuleVerdict.FAIL
    assert len(result.findings) == 1
    assert [gap.code for gap in result.coverage_gaps] == ["uncertain_symbol", "dynamic_keywords"]


def test_environment_reference_does_not_suppress_confirmed_environment_read() -> None:
    result = _run(
        "SEC001",
        "import os\nos.getenv('X')\nif flag:\n    from os import environ as env\nx = env\n",
    )
    assert result.verdict is RuleVerdict.FAIL
    assert len(result.findings) == 1
    assert [gap.code for gap in result.coverage_gaps] == ["uncertain_symbol"]


def test_approved_fixture_cannot_grant_its_approval_to_an_unrelated_field() -> None:
    fixture = make_source(
        "tests/conftest.py",
        "import pytest\n@pytest.fixture\ndef api_client(): return object()",
    )
    test = make_source(
        "tests/test_api.py",
        """\
import httpx
class Container:
    def __init__(self, other: httpx.AsyncClient):
        self.other = other

async def test_direct(api_client: httpx.AsyncClient):
    await api_client.get("/direct")

async def test_nested(api_client: Container):
    await api_client.other.get("/nested")
""",
    )
    context = make_context(
        analyze(fixture, test),
        roles={"fixture": ("tests/conftest.py",), "layer": ("tests/test_api.py",)},
        zones={"test": ("tests/**",)},
        code_policy=CodeConventionPolicy(
            raw_test_http_calls=(SymbolId("httpx.AsyncClient.get"),),
            test_http_fixture_roles=frozenset({Role("fixture")}),
        ),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    (finding,) = [item for item in result.findings if item.rule_id == RuleId("TEST002")]
    assert finding.enclosing_symbol == SymbolId("tests.test_api.test_nested")
