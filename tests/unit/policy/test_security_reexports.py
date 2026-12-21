"""A project import can re-export a catalog function without wrapping it."""

from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.configuration.catalog import AccessPath, CatalogEntry, Effect
from taut.configuration.effective_policy import BoundaryPolicy
from taut.configuration.manifest import Role
from taut.domain.evaluations import RuleVerdict
from taut.domain.findings import EvidenceItem
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.incremental import ChangeSet, ImpactGraph
from taut.policy.context import PolicyContext
from taut.policy.engine import PolicyEngine
from taut.policy.rule import RuleEvaluation
from taut.policy.rules import builtin_rule_registry

_CONSUMER = ModuleId("app.consumer")
_CONFIG = ModuleId("app.config")
_ALIAS = "from os import getenv as load"
_USE = "from app.config import load as read\nvalue = read(key)"


def _context(
    exports: str,
    consumer: str = _USE,
    *,
    allowed: bool = False,
    catalog: tuple[CatalogEntry, ...] = (),
) -> PolicyContext:
    return make_context(
        analyze(
            make_source("app/config.py", exports),
            make_source("app/consumer.py", consumer),
        ),
        roles={"service": ("app/consumer.py",), "config": ("app/config.py",)},
        boundary_policy=BoundaryPolicy(
            configuration_roles=frozenset({Role("config"), Role("service")})
            if allowed
            else frozenset({Role("config")})
        ),
        allowed_imports={"service": frozenset({"config"})},
        extra_catalog_entries=catalog,
    )


def _security(context: PolicyContext) -> RuleEvaluation:
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    (evaluation,) = [
        item
        for item in result.evaluations
        if item.rule_id == RuleId("SEC001") and item.target.module_id == _CONSUMER
    ]
    return evaluation


@pytest.mark.parametrize(
    "consumer", [_USE, "import app.config as settings\nvalue = settings.load(key)"]
)
def test_explicit_reexport_is_direct_access_in_callers_role(consumer: str) -> None:
    result = _security(_context(_ALIAS, consumer))
    assert result.verdict is RuleVerdict.FAIL
    (finding,) = result.findings
    assert finding.primary_location.display_line == 2
    assert EvidenceItem("origin", "os.getenv") in finding.evidence
    assert _security(_context(_ALIAS, consumer, allowed=True)).verdict is RuleVerdict.PASS


@pytest.mark.parametrize(
    "exports",
    [
        "from local import getenv as load",
        "from os import *",
        "def factory():\n    from os import getenv as load\n    return load",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from os import getenv as load",
        _ALIAS + "\ndef load(key): return cached[key]",
        _ALIAS + "\nload = get_cached",
        _ALIAS + "\nfrom local import read as load",
        "import os\ndef load(key): return os.getenv(key)",
    ],
)
def test_no_inference_from_names_wildcards_or_shadowed_imports(exports: str) -> None:
    assert _security(_context(exports)).verdict is RuleVerdict.PASS


def test_explicit_approved_catalog_entry_keeps_precedence() -> None:
    approved = CatalogEntry(
        SymbolId("app.config.load"),
        frozenset({Effect.SECURITY_ENVIRONMENT}),
        AccessPath.APPROVED_WRAPPER,
    )
    assert _security(_context(_ALIAS, catalog=(approved,))).verdict is RuleVerdict.PASS


@pytest.mark.parametrize(
    ("exports", "consumer"),
    [
        ("if flag:\n    " + _ALIAS + "\nelse:\n    from local import read as load", _USE),
        (_ALIAS + "\nif flag: load = cached", _USE),
        (_ALIAS + "\nfrom local import *", _USE),
        (_ALIAS, "if flag:\n    from app.config import load as read\nread(key)"),
    ],
)
def test_conditional_reexport_has_precise_gap_and_preserves_other_findings(
    exports: str, consumer: str
) -> None:
    possible = _context(exports, consumer)
    result = _security(possible)
    assert result.verdict is RuleVerdict.INDETERMINATE
    (call,) = possible.model.calls_in(_CONSUMER)
    assert result.reason and result.reason.call_ids == (call.id,)
    mixed = _context(exports, consumer + "\nimport os\nos.getenv(key)")
    error = _security(mixed)
    assert error.verdict is RuleVerdict.FAIL
    assert len(error.findings) == 1
    (gap,) = error.coverage_gaps
    assert gap.call_ids == (mixed.model.calls_in(_CONSUMER)[0].id,)


def test_export_only_change_invalidates_consumer() -> None:
    old = _context("from local import getenv as load")
    new = _context(_ALIAS)
    engine = PolicyEngine(builtin_rule_registry())
    incremental = engine.run_incremental(
        new,
        old,
        engine.run_tracked(old),
        ChangeSet(frozenset(), frozenset({_CONFIG}), frozenset()),
        ImpactGraph(frozenset({_CONFIG, _CONSUMER})),
    )
    assert not incremental.state.full_rerun
    assert incremental.result == engine.run(new)
    assert _security(old).verdict is RuleVerdict.PASS
    assert _security(new).verdict is RuleVerdict.FAIL


def test_allowed_role_does_not_resolve_an_ambiguous_security_candidate() -> None:
    source = (
        "if flag:\n    from app.config import load as read\n"
        "else:\n    from local import read\nread(key)"
    )
    context = _context(_ALIAS, source, allowed=True)
    evaluation = _security(context)
    assert evaluation.verdict is RuleVerdict.INDETERMINATE
    assert evaluation.reason and evaluation.reason.code == "uncertain_symbol"
    assert evaluation.reason.call_ids == (context.model.calls_in(_CONSUMER)[0].id,)
