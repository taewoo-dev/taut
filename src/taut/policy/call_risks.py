"""Surface policy-relevant calls without turning spelling into a verdict."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from taut.configuration.manifest import Zone
from taut.domain.evaluations import RuleLevel, RuleTarget
from taut.domain.facts import CallFact, GuardKind, ResolutionState, SyntaxPosition
from taut.domain.ids import FactId, RuleId, display_symbol
from taut.domain.reports import CallRisk, CoverageIssue
from taut.domain.snapshot import lexical_only
from taut.policy.context import PolicyContext
from taut.policy.registry import RuleRegistry

_TX = RuleId("TX001")


def _site(call: CallFact, role: str, rule: RuleId, evidence: str, reason: str) -> CallRisk:
    return CallRisk(
        path=call.location.path.value,
        line=call.location.display_line,
        column=call.location.display_column,
        rule_id=rule.value,
        role=role,
        owner=call.enclosing_symbol.value if call.enclosing_symbol else "",
        call=display_symbol(call.ref.written_name),
        state="lexical" if evidence == "operation" and call.ref.symbol else call.ref.state.value,
        candidates=tuple(sorted({symbol.value for symbol in call.ref.candidates})),
        evidence=evidence,
        reason=reason,
    )


def _unverified_completion(call: CallFact, context: PolicyContext) -> bool:
    if call.ref.candidates or call.arguments or call.has_keyword_unpack:
        return False
    receiver, _, method = call.ref.written_name.rpartition(".")
    if not receiver or method not in {"commit", "rollback"}:
        return False
    if call.ref.state is not ResolutionState.RESOLVED:
        return True
    return lexical_only(
        call, context.indexes.functions_by_symbol, context.indexes.classes_by_symbol
    )


def _reported(issues: tuple[CoverageIssue, ...]) -> dict[FactId, list[CoverageIssue]]:
    by_call: dict[FactId, list[CoverageIssue]] = defaultdict(list)
    for issue in issues:
        if issue.reason.code == "incomplete_module":
            continue
        target = issue.target
        if target.kind is RuleTarget.CALL and target.fact_id is not None:
            by_call[target.fact_id].append(issue)
        else:
            for key in issue.reason.call_ids:
                by_call[key].append(issue)
    return by_call


def _sites(
    context: PolicyContext, registry: RuleRegistry, issues: dict[FactId, list[CoverageIssue]]
) -> Iterator[CallRisk]:
    policy = context.policy
    definition = registry.definitions.get(_TX)
    setting = policy.rules.get(_TX)
    zones: frozenset[Zone] = (
        policy.rule_zones.get(_TX, definition.applies_to_zones)
        if definition and setting and setting.level is not RuleLevel.OFF
        else frozenset()
    )
    for module_id in context.model.modules():
        facts = context.model.module(module_id)
        assignment = context.classification.get(module_id)
        outside_owner = (
            assignment.zone in zones
            and bool(policy.transaction_owner_roles)
            and assignment.role is not None
            and assignment.role not in policy.transaction_owner_roles
        )
        if not facts.module.is_policy_target or not (issues or outside_owner):
            continue
        role = assignment.role.value if assignment.role else "(unclassified)"
        for call in facts.calls:
            if (
                call.context.guard is GuardKind.TYPE_CHECKING_ONLY
                or call.context.position is SyntaxPosition.ANNOTATION
            ):
                continue
            reported = issues.get(call.id, ())
            for issue in reported:
                yield _site(call, role, issue.rule_id, "rule_gap", issue.reason.code)
            if (
                outside_owner
                and _unverified_completion(call, context)
                and not any(i.rule_id == _TX for i in reported)
            ):
                yield _site(call, role, _TX, "operation", "unverified_transaction_receiver")


def call_risks(
    context: PolicyContext, registry: RuleRegistry, issues: tuple[CoverageIssue, ...]
) -> tuple[CallRisk, ...]:
    """Preserve actual gap locations and a separate, non-diagnostic review queue."""
    return tuple(sorted(set(_sites(context, registry, _reported(issues)))))
