from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from taut.configuration.assurance import BUILTIN_ASSURANCE_FEATURES
from taut.configuration.model import ProjectConfiguration
from taut.domain.evaluations import RuleLevel, RuleSetting
from taut.domain.frozen import FrozenMap
from taut.domain.ids import RuleId
from taut.domain.location import ConfigPath
from taut.loading.config_loader import load_project_configuration
from taut.loading.configuration_document import parse_configuration_document
from taut.review.policy import compare_policy

_FEATURES = dict.fromkeys(BUILTIN_ASSURANCE_FEATURES, "absent")
_ROLES = {"router": ["http/*.py"], "service": ["service/*.py"]}


def _load(**overrides: object) -> ProjectConfiguration:
    settings = {
        "roles": _ROLES,
        "allow": {"router": ["service"], "service": []},
        "assurance": {"features": _FEATURES},
        **overrides,
    }
    document = parse_configuration_document(
        {"tool": {"taut": settings}}, ConfigPath("pyproject.toml")
    )
    return load_project_configuration(Path("."), document=document)


def _impacts(before: ProjectConfiguration, after: ProjectConfiguration) -> dict[str, str]:
    rows = compare_policy(before, after)
    assert [row["field"] for row in rows] == sorted({row["field"] for row in rows})
    reverse = compare_policy(after, before)
    inverse = {"tightened": "weakened", "weakened": "tightened", "changed": "changed"}
    assert {row["field"]: row["impact"] for row in reverse} == {
        row["field"]: inverse[row["impact"]] for row in rows
    }
    return {row["field"]: row["impact"] for row in rows}


def test_max_lines_uses_effective_per_role_limits() -> None:
    before = _load(role_max_lines={"router": 300})
    after = _load(max_lines=1000, role_max_lines={"service": 700})
    assert compare_policy(before, after) == [
        {"field": "max_lines", "before": "700", "after": "1000", "impact": "weakened"},
        {"field": "role_max_lines.router", "before": "300", "after": "1000", "impact": "weakened"},
    ]
    assert _impacts(before, _load(max_lines=500, role_max_lines={"router": 350})) == {
        "max_lines": "tightened",
        "role_max_lines.router": "weakened",
    }


def test_compare_effective_settings_ignores_order_redundant_selectors_and_cache() -> None:
    before = _load(
        providers=["taut.python-core", "taut.fastapi"],
        roles={"service": ["service/*.py"], "router": ["http/*.py", "http/**/*.py"]},
        include=["other/*.py", "src/*.py"],
        zones={"test": ["tests/*.py", "tests/**/*.py"]},
        rule_zones={"TX001": ["prod"]},
        cache={"enabled": False, "directory": "alternate"},
    )
    after = _load(
        providers=["taut.fastapi", "taut.python-core"],
        include=["src/*.py", "other/*.py"],
        zones={"test": ["tests/*.py"]},
        role_groups={"services": ["service"]},
        allow={"router": ["@services"], "service": []},
    )
    assert compare_policy(before, after) == []


def test_disabled_strict_mode_does_not_duplicate_every_rule() -> None:
    assert compare_policy(_load(), _load(strict=False)) == [
        {"field": "strict", "before": "true", "after": "false", "impact": "weakened"}
    ]


def test_rule_zone_defaults_come_from_registry() -> None:
    after = _load(
        rules={"IMPORT001": "advisory"},
        rule_zones={
            "IMPORT001": ["prod"],
            "TEST002": ["test"],
            "TX001": ["prod", "script"],
            "TX003": ["script"],
        },
    )
    assert _impacts(_load(), after) == {
        "rules.IMPORT001": "weakened",
        "rule_zones.IMPORT001": "weakened",
        "rule_zones.TX001": "tightened",
        "rule_zones.TX003": "changed",
    }


def test_pack_provider_and_scope_changes() -> None:
    before = _load(include=["app/*.py", "tests/*.py"], source_roots=["app", "."])
    after = _load(
        packs=["taut.backend", "extra"],
        providers=["taut.python-core"],
        include=["app/*.py"],
        exclusions=[{"patterns": ["app/generated/*.py"], "reason": "sensitive"}],
    )
    assert _impacts(before, after) == {
        "include": "weakened",
        "exclude": "weakened",
        "source_roots": "changed",
        "packs": "tightened",
        "providers": "weakened",
    }
    assert "sensitive" not in json.dumps(compare_policy(before, after))
    assert _impacts(after, replace(after, force_include=("tests/*.py",))) == {
        "force_include": "tightened",
    }


def test_matching_exclusion_declaration_affects_assurance_even_when_already_excluded() -> None:
    before = _load(exclude=["generated/*.py"])
    after = _load(exclusions=[{"patterns": ["generated/*.py"], "reason": "generated"}])
    assert _impacts(before, after) == {"exclusions": "weakened"}


def test_role_priority_zone_assignment_and_permitted_dependencies() -> None:
    after = _load(
        roles={
            "service": ["service/*.py"],
            "router": {"include": ["routes/*.py"], "exclude": ["routes/x.py"], "priority": 20},
        },
        allow={"router": ["service", "router"], "service": []},
        zones={"script": ["scripts/*.py"]},
        default_zone="test",
        transaction={"owner_roles": ["service"]},
    )
    assert _impacts(_load(), after) == {
        "roles.router.priority": "changed",
        "roles.router.include": "changed",
        "roles.router.exclude": "changed",
        "allow.router": "weakened",
        "zones.script": "changed",
        "default_zone": "changed",
        "transaction.owner_roles": "weakened",
    }


def test_sensitive_suppression_details_never_render_and_reason_edits_are_ignored() -> None:
    def with_approval(reason: str, target: str) -> ProjectConfiguration:
        return _load(
            approvals=[
                {"rule": "IMPORT001", "symbol": "app.start", "reason": reason, "target": target}
            ],
            assurance={
                "max_approvals": 2,
                "max_inline_ignores": 5,
                "features": {**_FEATURES, "tests": "required"},
                "assertions": [
                    {
                        "domain": "dto",
                        "kind": "symbol",
                        "target": target,
                        "reason": reason,
                        "state": "not_applicable",
                    }
                ],
            },
        )

    after = with_approval("sensitive reason", "sensitive target")
    assert _impacts(_load(), after) == {
        "approvals": "weakened",
        "assurance.assertions": "weakened",
        "assurance.features.tests": "changed",
        "assurance.max_approvals": "weakened",
        "assurance.max_inline_ignores": "weakened",
    }
    assert "sensitive" not in json.dumps(compare_policy(_load(), after))
    assert not compare_policy(after, with_approval("other", "sensitive target"))
    assert _impacts(after, with_approval("other", "new target")) == {
        "approvals": "changed",
        "assurance.assertions": "changed",
    }


def test_plugin_parameter_contents_are_private_and_unknown_default_zones_are_neutral() -> None:
    base = _load()
    plugin = RuleId("EXTRA001")
    rule = RuleSetting(RuleLevel.ENFORCED, FrozenMap({"key": "sensitive"}))
    settings = FrozenMap({**base.policy.rules, plugin: rule})
    before = replace(base, policy=replace(base.policy, rules=settings))
    assert _impacts(base, before) == {"rules.EXTRA001": "tightened"}
    after = replace(
        before,
        policy=replace(
            before.policy,
            rules=FrozenMap({**settings, plugin: replace(rule, parameters=FrozenMap())}),
            rule_zones=FrozenMap({plugin: frozenset({before.manifest.default_zone})}),
        ),
    )
    assert _impacts(before, after) == {
        "rules.EXTRA001.parameters": "changed",
        "rule_zones.EXTRA001": "changed",
    }
    assert "sensitive" not in json.dumps(compare_policy(before, after))


def test_boundaries_security_and_custom_effects() -> None:
    boundary = {"name": "read-only", "roles": ["router"], "forbidden_calls": ["a", "b"]}
    direct = {"symbol": "project.now", "effects": ["time.now"]}
    before = _load(boundaries=[boundary], effects=[direct])
    after = _load(
        boundaries=[{**boundary, "forbidden_calls": ["a"], "forbidden_imports": ["httpx"]}],
        boundary_extensions={"entry_allowed_kinds": {"router": ["database"]}},
        security={"token_roles": ["adapter", "security", "router"]},
        effects=[{**direct, "access": "approved_wrapper"}],
        transaction={
            "owner_roles": ["service"],
            "session_providers": ["project.db"],
            "provider_item_types": {"project.db": "project.Session"},
        },
    )
    assert _impacts(before, after) == {
        "boundaries.read-only.forbidden_calls": "weakened",
        "boundaries.read-only.forbidden_imports": "tightened",
        "boundary_extensions.entry_allowed_kinds.router": "weakened",
        "security.allowed_roles.security.token": "weakened",
        "effects.project.now.access": "weakened",
        "transaction.owner_roles": "weakened",
        "transaction.session_providers": "changed",
        "transaction.provider_item_types.project.db": "changed",
    }
    assert _impacts(_load(), before)["effects.project.now.effects"] == "tightened"


def test_fixture_rule_missing_role_is_unrestricted_and_empty_role_denies_all() -> None:
    restricted = _load(code_conventions={"test_fixture_allowed_roles": {"router": []}})
    relaxed = _load(code_conventions={"test_fixture_allowed_roles": {"router": ["service"]}})
    field = "code_conventions.test_fixture_allowed_roles.router"
    assert _impacts(_load(), restricted) == {field: "tightened"}
    assert _impacts(restricted, relaxed) == {field: "weakened"}


def test_large_lists_are_bounded_and_new_exceptions_are_reported() -> None:
    after = _load(
        enum={"uppercase_value_exceptions": [f"app.Enum{i}" for i in range(10)]},
        code_conventions={"forbidden_runtime_calls": ["app.runtime.*"]},
    )
    rows = compare_policy(_load(), after)
    assert _impacts(_load(), after) == {
        "code_conventions.uppercase_enum_exceptions": "weakened",
        "code_conventions.forbidden_runtime_calls": "tightened",
    }
    assert rows[1]["after"].endswith("(+6 more)")


def test_boundary_coverage_and_exemptions_have_opposite_directions() -> None:
    after = _load(
        layers={"entry": ["service"], "bootstrap": ["service"]},
        transaction={"owner_roles": ["service"], "boundary_contexts": ["app.atomic"]},
        code_conventions={"model_roles": ["router"], "test_root_paths": ["tests", "tests/extra"]},
        external={"timeout_calls": ["app.call"]},
    )
    assert _impacts(_load(), after) == {
        "boundary_extensions.bootstrap_roles": "weakened",
        "boundary_extensions.entry_roles": "tightened",
        "boundary_extensions.http_timeout_calls": "tightened",
        "code_conventions.model_roles": "tightened",
        "code_conventions.test_root_paths": "weakened",
        "transaction.boundary_contexts": "weakened",
        "transaction.owner_roles": "weakened",
    }


def test_assignment_changes_are_deduplicated_and_compare_effective_limits() -> None:
    base = _load(role_max_lines={"router": 100})
    changes = compare_policy(
        base,
        base,
        assignments=[
            ("router", "service", "prod", "test"),
            ("router", "service", "prod", "prod"),
            ("service", "service", "prod", "test"),
        ],
    )
    fields = {change["field"]: change for change in changes}
    assert len(fields) == len(changes)
    assert fields["coverage.roles.router->service.max_lines"]["impact"] == "weakened"
    assert fields["coverage.zones.prod->test"]["weakening"] == "partial"


def test_equivalent_assignments_do_not_weaken_coverage() -> None:
    config = _load()
    assert not compare_policy(config, config, assignments=[("first", "second", "prod", "prod")])


def test_test_root_expansion_requires_disjoint_sources_and_positive_coverage() -> None:
    path = "plugin/checks/conftest.py"
    original = _load(include=["lib/*.py"], source_roots=["lib"])
    updated = _load(
        include=["lib/*.py", "plugin/**/*.py"],
        source_roots=["lib", "plugin"],
        code_conventions={"test_root_paths": ["tests", "plugin/checks"]},
    )

    def root_impact(before: ProjectConfiguration, after: ProjectConfiguration) -> str:
        return next(
            row["impact"]
            for row in compare_policy(before, after, expanded={path})
            if row["field"] == "code_conventions.test_root_paths"
        )

    assert root_impact(original, updated) == "changed"
    assert root_impact(_load(), updated) == "weakened"
    assert root_impact(_load(source_roots=["plugin"]), updated) == "weakened"
    assert root_impact(replace(original, force_include=(path,)), updated) == "weakened"
    assert root_impact(original, replace(updated, force_include=(path,))) == "weakened"
    # An added selector without proof of a newly analyzed file remains a relaxation.
    assert _impacts(original, updated)["code_conventions.test_root_paths"] == "weakened"
