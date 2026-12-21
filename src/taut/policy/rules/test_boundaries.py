from __future__ import annotations

from taut.configuration.manifest import Role, Zone
from taut.domain.evaluations import (
    ChangeImpact,
    EvaluationReason,
    RuleTarget,
    RuleTargetRef,
    RuleVerdict,
)
from taut.domain.facts import AnalysisStage
from taut.domain.findings import Finding
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.domain.location import ProjectPath, SourceRange
from taut.policy.context import PolicyContext
from taut.policy.rule import RuleDefinition, RuleEvaluation, RuleRequirements
from taut.policy.rules.helpers import (
    module_call_result,
    module_fact_uncertainty,
    unresolved_call_evaluation,
)
from taut.policy.rules.layer_boundaries import (
    RULE_VERSION,
    build_boundary_finding,
)
from taut.policy.rules.test_fixture_graph import FixtureGraph

TEST_LAYOUT_RULE_ID = RuleId("TEST001")
TEST_HTTP_RULE_ID = RuleId("TEST002")
TEST_HTTP_RULE_VERSION = 5
TEST_FIXTURE_RULE_ID = RuleId("TEST003")
_TEST_ZONE = frozenset({Zone("test")})


class TestFixtureLayoutRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("TEST001 requires a module target")
        uncertainty = module_fact_uncertainty(
            TEST_LAYOUT_RULE_ID, target, context, target.module_id
        )
        if uncertainty is not None:
            return uncertainty
        module = context.model.module(target.module_id).module
        path = module.path.value
        if path.rsplit("/", maxsplit=1)[-1] != "conftest.py":
            return RuleEvaluation(TEST_LAYOUT_RULE_ID, target, RuleVerdict.NOT_APPLICABLE, ())
        parent = path.rsplit("/", maxsplit=1)[0] if "/" in path else ""
        allowed = {root.value.rstrip("/") for root in context.policy.code.test_root_paths}
        if parent in allowed:
            return RuleEvaluation(TEST_LAYOUT_RULE_ID, target, RuleVerdict.PASS, ())
        finding = build_boundary_finding(
            TEST_LAYOUT_RULE_ID,
            module_id=target.module_id,
            subject=target.module_id,
            enclosing_symbol=None,
            location=_module_path_location(module.path),
            message_key="test.nested_conftest",
            kind="conftest",
            value=path,
        )
        return RuleEvaluation(TEST_LAYOUT_RULE_ID, target, RuleVerdict.FAIL, (finding,))


def _module_path_location(path: ProjectPath) -> SourceRange:
    return SourceRange(path, 0, 0, 0, 0)


class TestRawHttpRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("TEST002 requires a module target")
        uncertainty = module_fact_uncertainty(TEST_HTTP_RULE_ID, target, context, target.module_id)
        if uncertainty is not None:
            return uncertainty
        role = context.classification.get(target.module_id).role
        if role in context.policy.code.test_http_fixture_roles:
            return RuleEvaluation(TEST_HTTP_RULE_ID, target, RuleVerdict.PASS, ())
        graph = FixtureGraph(context)
        forbidden = set(context.policy.code.raw_test_http_calls).union(
            context.policy.code.raw_test_http_client_constructors
        )
        uncertainty = unresolved_call_evaluation(
            TEST_HTTP_RULE_ID, target, context, target.module_id, tuple(forbidden)
        )
        findings: list[Finding] = []
        for call in context.model.calls_in(target.module_id):
            symbol = call.ref.symbol
            if symbol is None or symbol not in forbidden:
                continue
            if _uses_approved_fixture(
                call.ref.written_name,
                call.enclosing_symbol,
                context,
                graph,
            ):
                continue
            findings.append(
                build_boundary_finding(
                    TEST_HTTP_RULE_ID,
                    module_id=target.module_id,
                    subject=call.id,
                    enclosing_symbol=call.enclosing_symbol,
                    location=call.location,
                    message_key="test.raw_http_client",
                    rule_version=TEST_HTTP_RULE_VERSION,
                    kind="raw_http",
                    value=symbol.value,
                )
            )
        return module_call_result(TEST_HTTP_RULE_ID, target, findings, uncertainty)


def _uses_approved_fixture(
    written_name: str,
    enclosing_symbol: SymbolId | None,
    context: PolicyContext,
    graph: FixtureGraph,
) -> bool:
    if enclosing_symbol is None or written_name.count(".") != 1:
        return False
    receiver, _, _ = written_name.partition(".")
    function = context.fixture_index.functions.get(enclosing_symbol)
    return (
        function is not None
        and any(parameter.name == receiver for parameter in function.parameters)
        and graph.approved_http(receiver, function)
    )


def _fixture_dependencies(
    module_id: ModuleId, context: PolicyContext, allowed: frozenset[Role]
) -> tuple[list[Finding], set[str]]:
    graph = FixtureGraph(context)
    findings: list[Finding] = []
    gaps: set[str] = set()
    for function in context.model.module(module_id).functions:
        if not function.name.startswith("test_"):
            continue
        fixtures, unknown = graph.closure(function)
        gaps.update(unknown)
        for fixture, chain in fixtures:
            fixture_role = context.classification.get(fixture.module_id).role
            if fixture_role in allowed:
                continue
            findings.append(
                build_boundary_finding(
                    TEST_FIXTURE_RULE_ID,
                    module_id=module_id,
                    subject=fixture.symbol,
                    enclosing_symbol=function.symbol_id,
                    location=function.location,
                    message_key="test.fixture_role_forbidden",
                    kind="fixture_dependency",
                    value=" -> ".join(chain) + f" ({fixture.symbol.value})",
                )
            )
    return findings, gaps


class TestFixtureBoundaryRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        rule_id = TEST_FIXTURE_RULE_ID
        if target.module_id is None:
            raise ValueError("TEST003 requires a module target")
        role = context.classification.get(target.module_id).role
        allowed = context.policy.code.test_fixture_allowed_roles.get(role) if role else None
        if allowed is None:
            return RuleEvaluation(rule_id, target, RuleVerdict.NOT_APPLICABLE, ())
        uncertainty = module_fact_uncertainty(rule_id, target, context, target.module_id)
        if uncertainty is not None:
            return uncertainty
        findings, gaps = _fixture_dependencies(target.module_id, context, allowed)
        reasons = tuple(
            EvaluationReason("fixture_resolution_incomplete", value) for value in sorted(gaps)
        )
        if findings:
            return RuleEvaluation(
                rule_id, target, RuleVerdict.FAIL, tuple(findings), coverage_gaps=reasons
            )
        if reasons:
            return RuleEvaluation(rule_id, target, RuleVerdict.INDETERMINATE, (), reasons[0])
        return RuleEvaluation(rule_id, target, RuleVerdict.PASS, ())


def test_boundary_rule_definitions() -> tuple[RuleDefinition, ...]:
    requirements = RuleRequirements(frozenset(), AnalysisStage.FACTS_READY, False, False)
    return (
        RuleDefinition(
            RuleId("TEST003"),
            2,
            "Test layer fixture boundaries",
            "Use only allowed fixture roles, including indirect dependencies.",
            RuleTarget.MODULE,
            RuleRequirements(requirements.capabilities, AnalysisStage.FACTS_READY, False, True),
            ChangeImpact.PROJECT,
            TestFixtureBoundaryRule(),
            ("tests/fixtures/rules/test_fixture_boundary/compliant.py",),
            ("tests/fixtures/rules/test_fixture_boundary/violation.py",),
            applies_to_zones=_TEST_ZONE,
        ),
        RuleDefinition(
            TEST_LAYOUT_RULE_ID,
            RULE_VERSION,
            "No nested conftest files",
            "Keep shared fixtures in the single conftest.py at the configured test root.",
            RuleTarget.MODULE,
            requirements,
            ChangeImpact.SELF,
            TestFixtureLayoutRule(),
            ("tests/fixtures/rules/test_layout/compliant.py",),
            ("tests/fixtures/rules/test_layout/violation.py",),
            applies_to_zones=_TEST_ZONE,
        ),
        RuleDefinition(
            TEST_HTTP_RULE_ID,
            TEST_HTTP_RULE_VERSION,
            "No raw HTTP clients in tests",
            "Use an approved test client instead of a raw HTTP client in tests.",
            RuleTarget.MODULE,
            requirements,
            ChangeImpact.PROJECT,
            TestRawHttpRule(),
            ("tests/fixtures/rules/test_http/compliant.py",),
            ("tests/fixtures/rules/test_http/violation.py",),
            applies_to_zones=_TEST_ZONE,
        ),
    )
