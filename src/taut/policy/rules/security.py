from __future__ import annotations

from taut.configuration.catalog import AccessPath, Effect, EffectResolutionState
from taut.configuration.manifest import Role, Zone
from taut.domain.evaluations import (
    ChangeImpact,
    EvaluationReason,
    RuleTarget,
    RuleTargetRef,
    RuleVerdict,
)
from taut.domain.facts import (
    AnalysisStage,
    CallFact,
    ExecutionPhase,
    GuardKind,
    ImportIntent,
    ModuleFacts,
    ReferenceFact,
    ResolutionState,
)
from taut.domain.findings import EvidenceItem, Finding
from taut.domain.ids import FactId, ModuleId, RuleId, SymbolId
from taut.domain.relations import BindingKind
from taut.policy.context import PolicyContext
from taut.policy.rule import RuleDefinition, RuleEvaluation, RuleRequirements
from taut.policy.rules.helpers import (
    build_finding,
    module_call_result,
    module_fact_uncertainty,
)

RULE_ID = RuleId("SEC001")
RULE_VERSION = 4
_SECURITY_EFFECTS = frozenset(
    {
        Effect.SECURITY_ENVIRONMENT,
        Effect.SECURITY_SECRET,
        Effect.SECURITY_TOKEN,
    }
)
_ALL_ZONES = frozenset({Zone("prod"), Zone("test"), Zone("migration"), Zone("script")})


class DirectSecurityAccessRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("SEC001 requires a module target")
        uncertainty = module_fact_uncertainty(RULE_ID, target, context, target.module_id)
        if uncertainty is not None:
            return uncertainty
        role = context.classification.get(target.module_id).role
        if role is None:
            return RuleEvaluation(RULE_ID, target, RuleVerdict.NOT_APPLICABLE, ())
        module = context.model.module(target.module_id)
        findings, uncertainty = _security_calls(module, target, role, context)
        environment_gap = None
        for reference in module.references:
            if reference.ref.state is not ResolutionState.RESOLVED and (
                SymbolId("os.environ") in reference.ref.candidates
            ):
                environment_gap = EvaluationReason(
                    "uncertain_symbol",
                    "Could not resolve the environment reference required by this rule.",
                )
                continue
            if not _is_direct_environ_reference(reference, module.calls):
                continue
            effect = Effect.SECURITY_ENVIRONMENT
            if _role_allowed(role, effect, context):
                continue
            findings.append(_reference_finding(reference, role.value, effect))
        return module_call_result(RULE_ID, target, findings, uncertainty, extra_gap=environment_gap)


def _role_allowed(role: Role, effect: Effect, context: PolicyContext) -> bool:
    allowed = context.policy.security.allowed_roles.get(effect, frozenset())
    if effect in {Effect.SECURITY_ENVIRONMENT, Effect.SECURITY_SECRET}:
        allowed = allowed.union(context.policy.boundaries.configuration_roles)
        allowed = allowed.union(context.policy.boundaries.bootstrap_roles)
    return role in allowed


def _exported_calls(
    module_id: ModuleId,
    names: set[str],
    sensitive: dict[SymbolId, frozenset[Effect]],
    context: PolicyContext,
) -> dict[SymbolId, SymbolId | None]:
    """Only a named runtime import can export an external catalog entry.

    Bindings are in source order. An unconditional later binding replaces a
    previous import. An optional import or conditional write leaves a candidate.
    """
    module = context.model.module(module_id)
    imports = {
        item.id: item
        for item in module.imports
        if item.is_from
        and item.enclosing_symbol is None
        and item.context.guard is not GuardKind.TYPE_CHECKING_ONLY
    }
    if not any(
        (item.alias or item.imported_name.rsplit(".", 1)[-1]) in names for item in imports.values()
    ):
        return {}
    wildcard = any(item.imported_name == item.imported_module_name for item in imports.values())
    exported: dict[SymbolId, SymbolId | None] = {}
    for binding in context.model.bindings(module_id):
        if (
            binding.lexical_owner is not None
            or binding.local_name not in names
            or binding.context.execution_phase is not ExecutionPhase.MODULE_INIT
            or binding.context.guard is GuardKind.TYPE_CHECKING_ONLY
        ):
            continue
        alias = SymbolId(f"{module_id.value}.{binding.local_name}")
        item = imports.get(binding.defining_fact_id) if binding.defining_fact_id else None
        definite = binding.context.guard is GuardKind.UNCONDITIONAL and (
            item is None or item.intent is ImportIntent.NORMAL
        )
        if definite:
            exported.pop(alias, None)
        elif alias in exported:
            exported[alias] = None
        if item is None or binding.kind is not BindingKind.IMPORT:
            continue
        origin = binding.target.symbol
        if origin in sensitive and item.imported_name != item.imported_module_name:
            exported[alias] = origin if definite and not wildcard else None
    return exported


def _call_aliases(
    module: ModuleFacts, sensitive: dict[SymbolId, frozenset[Effect]], context: PolicyContext
) -> dict[SymbolId, SymbolId | None]:
    """Follow one explicit re-export through a directly imported project module."""
    dependencies = {item.value: item for item in context.model.imports_of(module.module.id)}
    requested: dict[ModuleId, set[str]] = {}
    for call in module.calls:
        symbols = (call.ref.symbol,) if call.ref.symbol else call.ref.candidates
        for symbol in symbols:
            owner, _, name = symbol.value.rpartition(".")
            if owner in dependencies and symbol not in context.canonical_catalog.entries:
                requested.setdefault(dependencies[owner], set()).add(name)
    aliases: dict[SymbolId, SymbolId | None] = {}
    for dependency, names in requested.items():
        aliases.update(_exported_calls(dependency, names, sensitive, context))
    return aliases


def _security_calls(
    module: ModuleFacts, target: RuleTargetRef, role: Role, context: PolicyContext
) -> tuple[list[Finding], RuleEvaluation | None]:
    # An allowance applies to a known operation. An unresolved security
    # candidate still leaves a coverage gap, even in an authorized role.
    sensitive = {
        symbol: effects
        for symbol, entry in context.canonical_catalog.entries.items()
        if (effects := entry.effects.intersection(_SECURITY_EFFECTS))
    }
    if not sensitive:
        return [], None
    aliases = _call_aliases(module, sensitive, context)
    pending: list[FactId] = []
    findings: list[Finding] = []
    for call in module.calls:
        symbol = call.ref.symbol
        if symbol is None:
            if any(
                candidate in aliases or context.model.canonical_symbol(candidate) in sensitive
                for candidate in call.ref.candidates
            ):
                pending.append(call.id)
            continue
        resolution = context.effect_of(call)
        if resolution.state is EffectResolutionState.NO_MATCH and symbol in aliases:
            origin = aliases[symbol]
            if origin is None:
                pending.append(call.id)
                continue
            entry = context.canonical_catalog.entries[origin]
            effects = sensitive[origin]
            access: AccessPath | None = entry.access_path
        else:
            origin = None
            effects = resolution.effects.intersection(_SECURITY_EFFECTS)
            access = resolution.access_path
        if access is AccessPath.DIRECT and any(
            not _role_allowed(role, effect, context) for effect in effects
        ):
            findings.append(_call_finding(call, role.value, effects, origin))
    if not pending:
        return findings, None
    reason = EvaluationReason(
        "uncertain_symbol", "Could not resolve a security-sensitive call.", call_ids=tuple(pending)
    )
    return findings, RuleEvaluation(RULE_ID, target, RuleVerdict.INDETERMINATE, (), reason)


def _is_direct_environ_reference(
    reference: ReferenceFact,
    calls: tuple[CallFact, ...],
) -> bool:
    if reference.ref.state is not ResolutionState.RESOLVED:
        return False
    if reference.ref.symbol is None or reference.ref.symbol.value != "os.environ":
        return False
    return not any(
        call.ref.symbol is not None
        and call.ref.symbol.value.startswith("os.environ.")
        and call.location.start_line == reference.location.start_line
        and call.location.start_column <= reference.location.start_column
        and call.location.end_column >= reference.location.end_column
        for call in calls
    )


def _call_finding(
    call: CallFact, role: str, effects: frozenset[Effect], origin: SymbolId | None = None
) -> Finding:
    symbol = call.ref.symbol.value if call.ref.symbol else call.ref.written_name
    evidence: tuple[EvidenceItem, ...] = (
        EvidenceItem("effects", tuple(sorted(effect.value for effect in effects))),
    )
    if origin is not None:
        evidence += (EvidenceItem("origin", origin.value),)
    return build_finding(
        rule_id=RULE_ID,
        rule_version=RULE_VERSION,
        module_id=call.module_id,
        enclosing_symbol=call.enclosing_symbol,
        subject=call.id,
        normalized_subject=f"{role}:{symbol}:{call.id.value}",
        message_key="security.direct_access",
        arguments=(("role", role), ("call", symbol)),
        location=call.location,
        evidence=evidence,
    )


def _reference_finding(reference: ReferenceFact, role: str, effect: Effect) -> Finding:
    symbol = reference.ref.symbol.value if reference.ref.symbol else reference.ref.written_name
    return build_finding(
        rule_id=RULE_ID,
        rule_version=RULE_VERSION,
        module_id=reference.module_id,
        enclosing_symbol=reference.enclosing_symbol,
        subject=reference.id,
        normalized_subject=f"{role}:{symbol}:{reference.id.value}",
        message_key="security.direct_access",
        arguments=(("role", role), ("call", symbol)),
        location=reference.location,
        evidence=(EvidenceItem("effects", (effect.value,)),),
    )


def security_rule_definition() -> RuleDefinition:
    return RuleDefinition(
        id=RULE_ID,
        behavior_version=RULE_VERSION,
        title="Security-sensitive access boundaries",
        help=(
            "Handle environment values, secrets, and tokens in approved "
            "configuration or security functions."
        ),
        target=RuleTarget.MODULE,
        requirements=RuleRequirements(frozenset(), AnalysisStage.RESOLVED, False, False),
        change_impact=ChangeImpact.DEPENDENTS,
        implementation=DirectSecurityAccessRule(),
        compliant_fixtures=("tests/fixtures/rules/security/compliant.py",),
        violation_fixtures=("tests/fixtures/rules/security/violation.py",),
        applies_to_zones=_ALL_ZONES,
    )
