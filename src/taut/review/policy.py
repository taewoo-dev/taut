"""Review effective configuration changes without rendering raw configuration text."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import fields
from typing import Literal, cast

from taut.configuration.catalog import AccessPath
from taut.configuration.code_conventions import CodeConventionPolicy
from taut.configuration.effective_policy import BoundaryPolicy, EffectivePolicy
from taut.configuration.manifest import ProjectManifest, Role, Zone
from taut.configuration.model import ProjectConfiguration
from taut.configuration.path_patterns import compact_patterns
from taut.domain.evaluations import RuleLevel, RuleTarget
from taut.policy.rules import builtin_rule_registry

type _Impact = Literal["weakened", "tightened", "changed"]
_INVERSE: dict[_Impact, _Impact] = {
    "weakened": "tightened",
    "tightened": "weakened",
    "changed": "changed",
}


def _summary(items: set[str]) -> str:
    """Show only the differing members of a list, even for large allowlists."""
    names = sorted(items)
    result = ", ".join(names[:4])
    if len(names) > 4:
        result += f" (+{len(names) - 4} more)"
    return result or "[]"


class _Changes:
    def __init__(self) -> None:
        self.rows: list[dict[str, str]] = []

    def add(
        self, field: str, old: str, new: str, impact: _Impact = "changed", *, mixed: bool = False
    ) -> None:
        if old != new or mixed:
            row = {"field": field, "before": old, "after": new, "impact": impact}
            if mixed:
                row["weakening"] = "partial"
            self.rows.append(row)

    def limit(self, field: str, old: int, new: int) -> None:
        self.add(field, str(old), str(new), "weakened" if old < new else "tightened")

    def members(
        self,
        field: str,
        old: Iterable[object],
        new: Iterable[object],
        adding: _Impact = "changed",
    ) -> None:
        left, right = set(map(str, old)), set(map(str, new))
        if left == right:
            return
        impact = adding if left < right else _INVERSE[adding] if right < left else "changed"
        self.add(
            field,
            _summary(left - right),
            _summary(right - left),
            impact,
            mixed=impact == "changed" and adding != "changed",
        )

    def exceptions(self, field: str, old: Iterable[object], new: Iterable[object]) -> None:
        # Approval targets and assertion targets may be arbitrary user text.
        # Compare identity, never print the targets, reasons or plugin parameters.
        left, right = set(old), set(new)
        if left == right:
            return
        self.add(
            field,
            f"{len(left)} ({len(left - right)} removed)",
            f"{len(right)} ({len(right - left)} added)",
            "weakened" if left < right else "tightened" if right < left else "changed",
            mixed=bool(left - right and right - left),
        )


def _manifest(changes: _Changes, old: ProjectManifest, new: ProjectManifest) -> None:
    changes.add("default_zone", old.default_zone.value, new.default_zone.value)
    previous = {item.role: item for item in old.roles}
    current = {item.role: item for item in new.roles}
    for role in previous.keys() | current.keys():
        left, right = previous.get(role), current.get(role)
        field = f"roles.{role}"
        changes.members(
            f"{field}.include",
            compact_patterns(left.patterns if left else ()),
            compact_patterns(right.patterns if right else ()),
        )
        changes.members(
            f"{field}.exclude",
            compact_patterns(left.exclude if left else ()),
            compact_patterns(right.exclude if right else ()),
        )
        if left and right:
            changes.add(f"{field}.priority", str(left.priority), str(right.priority))
    old_zones = {item.zone: compact_patterns(item.patterns) for item in old.zones}
    new_zones = {item.zone: compact_patterns(item.patterns) for item in new.zones}
    for zone in old_zones.keys() | new_zones.keys():
        changes.members(f"zones.{zone}", old_zones.get(zone, ()), new_zones.get(zone, ()))


def _rules(changes: _Changes, old: ProjectConfiguration, new: ProjectConfiguration) -> None:
    before, after = old.policy, new.policy
    # Strict mode changes all enforced levels together. Emit one row for that
    # switch rather than a row per built-in rule that merely inherits it.
    changes.add(
        "strict",
        str(old.strict).lower(),
        str(new.strict).lower(),
        "tightened" if new.strict else "weakened",
    )
    levels = [RuleLevel.OFF, RuleLevel.ADVISORY, RuleLevel.ENFORCED]
    for rule in before.rules.keys() | after.rules.keys():
        left, right = before.rules.get(rule), after.rules.get(rule)
        if (
            old.strict == new.strict
            or not (left and right)
            or (new.strict and left.level is not RuleLevel.OFF and right.level is RuleLevel.OFF)
        ):
            start = left.level if left else RuleLevel.OFF
            end = right.level if right else RuleLevel.OFF
            changes.add(
                f"rules.{rule}",
                start.value,
                end.value,
                "tightened" if levels.index(start) < levels.index(end) else "weakened",
            )
        if left and right and left.parameters != right.parameters:
            changes.add(f"rules.{rule}.parameters", "previous", "updated")

    if before.rule_zones != after.rule_zones:
        _rule_zones(changes, before, after)


def _rule_zones(changes: _Changes, before: EffectivePolicy, after: EffectivePolicy) -> None:
    definitions = builtin_rule_registry().definitions
    for rule in before.rule_zones.keys() | after.rule_zones.keys():
        definition = definitions.get(rule)
        defaults = definition.applies_to_zones if definition else frozenset[Zone]()
        changes.members(
            f"rule_zones.{rule}",
            before.rule_zones.get(rule, defaults),
            after.rule_zones.get(rule, defaults),
            "tightened" if definition else "changed",
        )


def _assurance(changes: _Changes, old: ProjectConfiguration, new: ProjectConfiguration) -> None:
    left, right = old.assurance, new.assurance
    changes.limit("assurance.max_approvals", left.max_approvals, right.max_approvals)
    changes.limit("assurance.max_inline_ignores", left.max_inline_ignores, right.max_inline_ignores)
    # The loader folds reasoned exclusions into exclude. Show only the
    # additional assurance change for patterns already excluded on both sides.
    shared = set(old.exclude).intersection(new.exclude)
    changes.members(
        "exclusions",
        (p for item in left.exclusions for p in item.patterns if p in shared),
        (p for item in right.exclusions for p in item.patterns if p in shared),
        "weakened",
    )
    for name in left.features.keys() | right.features.keys():
        changes.add(
            f"assurance.features.{name}",
            str(left.features.get(name, "unspecified")),
            str(right.features.get(name, "unspecified")),
        )
    changes.exceptions(
        "assurance.assertions",
        ((a.domain, a.kind, a.target, a.state) for a in left.assertions),
        ((a.domain, a.kind, a.target, a.state) for a in right.assertions),
    )
    changes.exceptions(
        "approvals",
        (item.key for item in old.policy.approvals),
        (item.key for item in new.policy.approvals),
    )


def _allowances[K, T](
    changes: _Changes,
    prefix: str,
    left: Mapping[K, frozenset[T]],
    right: Mapping[K, frozenset[T]],
) -> None:
    for key in left.keys() | right.keys():
        field = f"{prefix}.{key}"
        if prefix == "code_conventions.test_fixture_allowed_roles" and (
            key not in left or key not in right
        ):
            # Missing means TEST003 is inapplicable, whereas [] forbids every fixture.
            changes.add(
                field,
                _summary(set(map(str, left[key]))) if key in left else "unrestricted",
                _summary(set(map(str, right[key]))) if key in right else "unrestricted",
                "tightened" if key in right else "weakened",
            )
            continue
        changes.members(
            field,
            left.get(key, ()),
            right.get(key, ()),
            "changed"
            if prefix == "allow" and (key not in left or key not in right)
            else "weakened",
        )


def _boundaries(changes: _Changes, old: EffectivePolicy, new: EffectivePolicy) -> None:
    _allowances(changes, "allow", old.allowed_imports, new.allowed_imports)
    _allowances(
        changes,
        "boundary_extensions.entry_allowed_kinds",
        old.boundaries.entry_allowed_kinds,
        new.boundaries.entry_allowed_kinds,
    )
    _allowances(
        changes,
        "code_conventions.test_fixture_allowed_roles",
        old.code.test_fixture_allowed_roles,
        new.code.test_fixture_allowed_roles,
    )
    _allowances(
        changes,
        "security.allowed_roles",
        old.security.allowed_roles,
        new.security.allowed_roles,
    )
    changes.members(
        "security.risky_symbol_prefixes",
        old.security.risky_symbol_prefixes,
        new.security.risky_symbol_prefixes,
        "tightened",
    )
    previous = {item.name: item for item in old.import_boundaries}
    current = {item.name: item for item in new.import_boundaries}
    for name in previous.keys() | current.keys():
        left, right = previous.get(name), current.get(name)
        prefix = f"boundaries.{name}"
        for key in ("roles", "forbidden_imports", "forbidden_calls"):
            changes.members(
                f"{prefix}.{key}", getattr(left, key, ()), getattr(right, key, ()), "tightened"
            )


def _transaction(changes: _Changes, old: EffectivePolicy, new: EffectivePolicy) -> None:
    # Recognized contexts and decorators authorize transaction boundaries.
    permissions = {"owner_roles", "boundary_decorators", "boundary_contexts"}
    for key in permissions | {"participant_roles", "session_providers"}:
        attribute = f"transaction_{key}"
        changes.members(
            f"transaction.{key}",
            getattr(old, attribute),
            getattr(new, attribute),
            "weakened" if key in permissions else "changed",
        )
    left, right = old.transaction_provider_item_types, new.transaction_provider_item_types
    for name in left.keys() | right.keys():
        changes.add(
            f"transaction.provider_item_types.{name}",
            str(left.get(name, "unset")),
            str(right.get(name, "unset")),
        )


_PERMITTED_ROLES = frozenset(
    {
        "bootstrap_roles",
        "configuration_roles",
        "implementation_construction_roles",
        "scoped_construction_roles",
        "dependency_registration_roles",
        "raw_query_roles",
        "test_http_fixture_roles",
    }
)
_CHECKED_ROLES = frozenset(
    {
        "entry_roles",
        "service_roles",
        "contract_roles",
        "adapter_roles",
        "query_roles",
        "model_roles",
        "schema_roles",
        "dto_roles",
        "router_roles",
        "snapshot_roles",
    }
)


_EXEMPTIONS = _PERMITTED_ROLES | {
    "external_call_wrappers",
    "raw_query_wrappers",
    "test_http_fixture_symbols",
}
_CHECKS = _CHECKED_ROLES | {
    "session_type_symbols",
    "external_client_constructors",
    "database_statement_calls",
    "http_timeout_calls",
    "logged_external_calls",
    "raw_sql_calls",
    "raw_sql_execution_methods",
    "query_write_method_prefixes",
}


def _options[T: (BoundaryPolicy, CodeConventionPolicy)](
    changes: _Changes, prefix: str, old: T, new: T
) -> None:
    """These policy records hold normalized symbol, role and name collections."""
    handled = {
        "entry_allowed_kinds",
        "test_fixture_allowed_roles",
        "response_mapper_name",
        "test_root_paths",
    }
    for item in fields(old):
        name = item.name
        if name in handled:
            continue
        left = cast(Iterable[object], getattr(old, name))
        right = cast(Iterable[object], getattr(new, name))
        direction: _Impact = "changed"
        if name.endswith("_exceptions") or name in _EXEMPTIONS:
            direction = "weakened"
        elif name in _CHECKS or "forbidden" in name or name.startswith("raw_test_http"):
            direction = "tightened"
        changes.members(f"{prefix}.{name}", left, right, direction)


def _test_roots(
    changes: _Changes, before: ProjectConfiguration, after: ProjectConfiguration, expanded: set[str]
) -> None:
    old = {p.value for p in before.policy.code.test_root_paths}
    new = {p.value for p in after.policy.code.test_root_paths}

    # Only a real conftest newly covered by a disjoint source root proves
    # expansion. Missing paths, old defaults and force-includes stay strict.
    def added_scope(root: str) -> bool:
        return f"{root}/conftest.py" in expanded and not any(
            p.value == "." or root == p.value or root.startswith(f"{p.value}/")
            for p in before.source_roots
        )

    extension = (
        old < new
        and not before.force_include
        and not after.force_include
        and all(added_scope(root) for root in new - old)
    )
    changes.members(
        "code_conventions.test_root_paths", old, new, "changed" if extension else "weakened"
    )


def _catalog(changes: _Changes, old: ProjectConfiguration, new: ProjectConfiguration) -> None:
    left, right = old.catalog.entries, new.catalog.entries
    for symbol in left.keys() | right.keys():
        previous, current = left.get(symbol), right.get(symbol)
        if previous == current:
            continue
        field = f"effects.{symbol}"
        impact: _Impact = "changed"
        if previous and current:
            impact = "tightened" if current.access_path is AccessPath.DIRECT else "weakened"
        changes.add(
            f"{field}.access",
            previous.access_path.value if previous else "unset",
            current.access_path.value if current else "unset",
            impact,
        )
        changes.members(
            f"{field}.effects",
            previous.effects if previous else (),
            current.effects if current else (),
            "changed"
            if any(
                entry and entry.access_path is AccessPath.APPROVED_WRAPPER
                for entry in (previous, current)
            )
            else "tightened",
        )


def _role_checks(policy: EffectivePolicy, role: Role) -> set[str]:
    """Role selectors guard checks in one direction and grant exemptions in the other."""
    checks = {f"boundaries.{b.name}" for b in policy.import_boundaries if role in b.roles}
    if role not in policy.transaction_owner_roles:
        checks.add("transaction.owner")
    for label, options in (("layers", policy.boundaries), ("code", policy.code)):
        for item in fields(options):
            name = item.name
            if name not in _PERMITTED_ROLES and name not in _CHECKED_ROLES:
                continue
            if (role in getattr(options, name)) == (name in _CHECKED_ROLES):
                checks.add(f"{label}.{name}")
    return checks


def _assignments(
    changes: _Changes,
    old: EffectivePolicy,
    new: EffectivePolicy,
    assignments: Iterable[tuple[str, str, str, str]],
) -> None:
    """Check actual scope changes on existing paths, independently of current findings."""
    transitions = set(assignments)
    if not transitions:
        return
    definitions = builtin_rule_registry().definitions

    def rules(policy: EffectivePolicy, zone: str) -> set[str]:
        return {
            rule.value
            for rule, setting in policy.rules.items()
            if setting.level is not RuleLevel.OFF
            and (definition := definitions.get(rule)) is not None
            and definition.target is not RuleTarget.PROJECT
            and Zone(zone) in policy.rule_zones.get(rule, definition.applies_to_zones)
        }

    for origin, destination in {(a, b) for _, _, a, b in transitions}:
        if origin != destination:
            changes.members(
                f"coverage.zones.{origin}->{destination}",
                rules(old, origin),
                rules(new, destination),
                "tightened",
            )
    for source, target in {(a, b) for a, b, _, _ in transitions}:
        if source != target and "(unclassified)" not in (source, target):
            left, right = Role(source), Role(target)
            field = f"coverage.roles.{source}->{target}"
            changes.members(field, _role_checks(old, left), _role_checks(new, right), "tightened")
            changes.limit(
                f"{field}.max_lines",
                old.max_lines_by_role.get(left, old.default_max_lines),
                new.max_lines_by_role.get(right, new.default_max_lines),
            )


def compare_policy(
    before: ProjectConfiguration,
    after: ProjectConfiguration,
    *,
    assignments: Iterable[tuple[str, str, str, str]] = (),
    expanded: Iterable[str] = (),
) -> list[dict[str, str]]:
    """Return policy changes, leaving ambiguous or mixed impacts unranked.

    List-valued rows show removed and added members. Render only semantic policy
    data, excluding config paths, cache settings and free-text justifications.
    """
    changes = _Changes()
    changes.members("packs", before.packs, after.packs, "tightened")
    changes.members("providers", before.providers, after.providers, "tightened")
    changes.members("source_roots", before.source_roots, after.source_roots)
    changes.members("include", before.include, after.include, "tightened")
    changes.members("force_include", before.force_include, after.force_include, "tightened")
    changes.members(
        "exclude", compact_patterns(before.exclude), compact_patterns(after.exclude), "weakened"
    )
    _manifest(changes, before.manifest, after.manifest)
    _test_roots(changes, before, after, set(expanded))
    _assignments(changes, before.policy, after.policy, assignments)
    _rules(changes, before, after)
    _assurance(changes, before, after)
    _catalog(changes, before, after)
    old, new = before.policy, after.policy
    changes.limit("max_lines", old.default_max_lines, new.default_max_lines)
    for role in old.max_lines_by_role.keys() | new.max_lines_by_role.keys():
        changes.limit(
            f"role_max_lines.{role}",
            old.max_lines_by_role.get(role, old.default_max_lines),
            new.max_lines_by_role.get(role, new.default_max_lines),
        )
    _boundaries(changes, old, new)
    _transaction(changes, old, new)
    _options(changes, "boundary_extensions", old.boundaries, new.boundaries)
    _options(changes, "code_conventions", old.code, new.code)
    changes.add(
        "code_conventions.response_mapper_name",
        old.code.response_mapper_name,
        new.code.response_mapper_name,
    )
    return sorted(changes.rows, key=lambda row: row["field"])
