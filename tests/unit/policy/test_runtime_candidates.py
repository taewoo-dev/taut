"""A known candidate can be risky only where its resolved call would violate policy."""

from __future__ import annotations

from dataclasses import replace

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.configuration.code_conventions import CodeConventionPolicy
from taut.configuration.effective_policy import BoundaryPolicy
from taut.configuration.manifest import Role
from taut.domain.evaluations import RuleVerdict
from taut.domain.frozen import FrozenMap
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.incremental import ChangeSet, ImpactGraph
from taut.policy.context import PolicyContext
from taut.policy.engine import PolicyEngine
from taut.policy.rule import RuleEvaluation
from taut.policy.rules import builtin_rule_registry

_LAYER = frozenset({Role("layer")})
_BOUNDARY = BoundaryPolicy(
    query_roles=_LAYER,
    entry_roles=_LAYER,
    logged_external_calls=(SymbolId("vendor.sender"),),
)
_SESSION = "from app.db import db\nasync def run():\n    async with db():\n        "
_API = ModuleId("app.api")


def _context(
    source: str, boundary: BoundaryPolicy = _BOUNDARY, helper: str = "def fetch(): pass"
) -> PolicyContext:
    return make_context(
        analyze(make_source("app/api.py", source), make_source("app/helper.py", helper)),
        roles={"layer": ("app/**",)},
        allowed_imports={"layer": frozenset({"layer"})},
        transaction_session_providers=frozenset({"app.db.db"}),
        code_policy=CodeConventionPolicy(forbidden_runtime_calls=("vendor.*.delay",)),
        boundary_policy=boundary,
    )


def _evaluate(rule: str, context: PolicyContext) -> RuleEvaluation:
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    (evaluation,) = [
        item
        for item in result.evaluations
        if item.rule_id == RuleId(rule) and item.target.module_id == _API
    ]
    return evaluation


def _choose(module: str, member: str) -> str:
    return (
        f"if flag:\n    from {module} import {member} as act\n"
        f"else:\n    from local import {member} as act\n"
    )


@pytest.mark.parametrize(
    ("rule", "module", "member", "body"),
    [
        ("IMPORT002", "importlib", "import_module", ""),
        ("RUNTIME001", "asyncio", "run", "async def run():\n    "),
        ("RUNTIME001", "vendor.tasks", "delay", ""),
        ("QUERY001", "app.db", "db", ""),
        ("QUERY001", "requests", "get", ""),
        ("ENTRY001", "requests", "get", ""),
        ("TX002", "requests", "get", _SESSION),
        ("TX002", "vendor.sender", "post", _SESSION),
    ],
)
def test_only_risky_candidates_leave_located_gaps(
    rule: str, module: str, member: str, body: str
) -> None:
    calls = body + "act(value); act(other)\n"
    control = _context(_choose("cache", member) + calls)
    assert _evaluate(rule, control).verdict is RuleVerdict.PASS
    possible = _context(_choose(module, member) + calls)
    evaluation = _evaluate(rule, possible)
    assert evaluation.verdict is RuleVerdict.INDETERMINATE
    assert not evaluation.findings
    pending = tuple(
        call.id for call in possible.model.calls_in(_API) if call.ref.written_name == "act"
    )
    assert len(pending) == 2
    assert evaluation.reason and evaluation.reason.call_ids == pending

    mixed = _context(
        _choose(module, member)
        + f"from {module} import {member} as direct\n"
        + body
        + "act(value); direct(value)\n"
    )
    failure = _evaluate(rule, mixed)
    assert failure.verdict is RuleVerdict.FAIL
    assert len(failure.findings) == 1
    (gap,) = failure.coverage_gaps
    assert gap.call_ids == tuple(
        call.id for call in mixed.model.calls_in(_API) if call.ref.written_name == "act"
    )


@pytest.mark.parametrize(
    ("rule", "source"),
    [
        ("TX002", _choose("requests", "get") + "act(value)"),
        ("RUNTIME001", _choose("asyncio", "run") + "def main(): act(value)"),
        ("RUNTIME001", "def main(task): task.delay()"),
        ("IMPORT002", "def main(loader): loader.import_module('something')"),
        ("ENTRY001", "def main(client): client.get(value)"),
        ("QUERY001", "def main(repo): repo.db()"),
    ],
)
def test_no_uncertainty_from_names_or_inapplicable_context(rule: str, source: str) -> None:
    assert _evaluate(rule, _context(source)).verdict is RuleVerdict.PASS


def test_entry_allowance_and_role_are_checked_before_external_candidates() -> None:
    source = _choose("requests", "get") + "act(value)"
    allowed = replace(
        _BOUNDARY,
        entry_allowed_kinds=FrozenMap({Role("layer"): frozenset({"external"})}),
    )
    assert _evaluate("ENTRY001", _context(source, allowed)).verdict is RuleVerdict.PASS
    unrelated = _context(source, BoundaryPolicy())
    for rule in ("ENTRY001", "QUERY001"):
        assert _evaluate(rule, unrelated).verdict is RuleVerdict.NOT_APPLICABLE


def test_possible_session_is_not_proof_of_an_open_transaction() -> None:
    source = (
        _choose("app.db", "db")
        + "import requests\nasync def run():\n    async with act(): requests.get(value)"
    )
    context = _context(source)
    evaluation = _evaluate("TX002", context)
    assert evaluation.verdict is RuleVerdict.INDETERMINATE
    assert evaluation.reason
    (call_id,) = evaluation.reason.call_ids
    assert context.model.call(call_id).ref.symbol == SymbolId("requests.get")


def test_changed_candidate_body_invalidates_dependent_transaction_coverage() -> None:
    source = _choose("app.helper", "fetch") + _SESSION + "act()"
    old = _context(source)
    new = _context(source, helper="import requests\ndef fetch(): return requests.get('url')")
    assert _evaluate("TX002", old).verdict is RuleVerdict.PASS
    assert _evaluate("TX002", new).verdict is RuleVerdict.INDETERMINATE
    helper = ModuleId("app.helper")
    changes = ChangeSet(frozenset(), frozenset({helper}), frozenset())
    graph = ImpactGraph(frozenset({helper, _API}))
    engine = PolicyEngine(builtin_rule_registry())
    incremental = engine.run_incremental(new, old, engine.run_tracked(old), changes, graph)
    assert not incremental.state.full_rerun
    assert incremental.result == engine.run(new)


def test_uncertain_atomic_decorator_applies_only_to_its_body() -> None:
    source = (
        _choose("tortoise.transactions", "atomic")
        + "import requests\n@act()\ndef run(): return requests.get(url)\n"
        + "def other(): return requests.get(url)"
    )
    context = _context(source)
    evaluation = _evaluate("TX002", context)
    assert evaluation.verdict is RuleVerdict.INDETERMINATE
    assert evaluation.reason
    (call_id,) = evaluation.reason.call_ids
    assert context.model.call(call_id).enclosing_symbol == SymbolId("app.api.run")


def test_candidate_evaluations_respect_explicit_zone_scope() -> None:
    rules = {"TX002", "IMPORT002", "RUNTIME001", "ENTRY001", "QUERY001"}
    source = (
        _choose("requests", "get")
        + _SESSION
        + "act(url)\n"
        + _choose("asyncio", "run")
        + "async def dispatch(): act(coro)\n"
        + _choose("importlib", "import_module")
        + "act(name)"
    )
    context = make_context(
        analyze(make_source("app/api.py", source)),
        roles={"layer": ("app/**",)},
        zones={"test": ("app/**",)},
        rule_zones={name: frozenset({"prod"}) for name in rules},
        boundary_policy=_BOUNDARY,
        transaction_session_providers=frozenset({"app.db.db"}),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    assert not [item for item in result.evaluations if item.rule_id.value in rules]
