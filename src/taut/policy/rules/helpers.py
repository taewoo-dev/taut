from __future__ import annotations

from collections.abc import Callable, Sequence

from taut.configuration.catalog import Effect
from taut.domain.evaluations import EvaluationReason, RuleTargetRef, RuleVerdict
from taut.domain.facts import CompletenessState, ResolutionState
from taut.domain.findings import (
    EvidenceItem,
    Finding,
    FindingSubject,
    RelatedLocation,
    ScalarValue,
    make_fingerprint,
)
from taut.domain.frozen import FrozenMap
from taut.domain.ids import FactId, ModuleId, RuleId, SymbolId
from taut.domain.location import SourceRange
from taut.policy.context import PolicyContext
from taut.policy.rule import RuleEvaluation


def incomplete_module_evaluation(
    rule_id: RuleId, target: RuleTargetRef, context: PolicyContext, module_id: ModuleId
) -> RuleEvaluation | None:
    module = context.model.module(module_id)
    if module.completeness.state is CompletenessState.COMPLETE:
        return None
    return RuleEvaluation(
        rule_id,
        target,
        RuleVerdict.INDETERMINATE,
        (),
        EvaluationReason("incomplete_module", "Module facts required by this rule are incomplete."),
    )


def uncertain_provider_evaluation(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    capability_names: tuple[str, ...],
    module_id: ModuleId,
    require_capabilities: bool = False,
    relevant_fact: Callable[[object], bool] | None = None,
) -> RuleEvaluation | None:
    model = context.model
    for capability in capability_names:
        if require_capabilities and capability not in model.capabilities():
            return RuleEvaluation(
                rule_id,
                target,
                RuleVerdict.INDETERMINATE,
                (),
                EvaluationReason(
                    "missing_capability",
                    f"provider capability {capability} is unavailable.",
                ),
            )
        for fact in context.framework.facts_in(capability, module_id):
            if relevant_fact is not None and not relevant_fact(fact):
                continue
            confidence = getattr(fact, "confidence", ResolutionState.RESOLVED)
            if confidence is not ResolutionState.RESOLVED:
                return RuleEvaluation(
                    rule_id,
                    target,
                    RuleVerdict.INDETERMINATE,
                    (),
                    EvaluationReason(
                        "uncertain_provider_fact",
                        "The provider could not establish the facts required by this rule.",
                    ),
                )
    return None


def rule_uncertainty(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    module_id: ModuleId,
    capabilities: tuple[str, ...] = (),
    require_capabilities: bool = False,
    relevant_fact: Callable[[object], bool] | None = None,
) -> RuleEvaluation | None:
    return incomplete_module_evaluation(rule_id, target, context, module_id) or (
        uncertain_provider_evaluation(
            rule_id,
            target,
            context,
            capabilities,
            module_id,
            require_capabilities,
            relevant_fact,
        )
        if capabilities
        else None
    )


def target_uncertainty(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    capabilities: tuple[str, ...] = (),
    require_capabilities: bool = False,
    relevant_fact: Callable[[object], bool] | None = None,
) -> RuleEvaluation | None:
    if target.module_id is None:
        return None
    return rule_uncertainty(
        rule_id,
        target,
        context,
        target.module_id,
        capabilities,
        require_capabilities,
        relevant_fact,
    )


def module_fact_uncertainty(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    module_id: ModuleId,
    *,
    imports: bool = True,
    calls: bool = True,
    references: bool = True,
) -> RuleEvaluation | None:
    """Propagate module completeness; edge checks use resolver-owned predicates."""
    incomplete = incomplete_module_evaluation(rule_id, target, context, module_id)
    if incomplete is not None:
        return incomplete
    return None


def project_fact_uncertainty(
    rule_id: RuleId, target: RuleTargetRef, context: PolicyContext
) -> RuleEvaluation | None:
    """Project graph rules remain deterministic only over a complete graph."""
    if any(
        context.model.module(module_id).completeness.state is not CompletenessState.COMPLETE
        for module_id in context.model.modules()
    ):
        return RuleEvaluation(
            rule_id,
            target,
            RuleVerdict.INDETERMINATE,
            (),
            EvaluationReason(
                "incomplete_project", "The project graph required by this rule is incomplete."
            ),
        )
    return None


def unresolved_call_evaluation(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    module_id: ModuleId,
    candidates: tuple[SymbolId, ...],
    *,
    prefixes: tuple[str, ...] = (),
    effect: Effect | None = None,
) -> RuleEvaluation | None:
    """Return indeterminate when a module call may be a relevant symbol."""
    names = frozenset(candidates)
    uncertain: list[FactId] = []
    for call in context.model.calls_in(module_id):
        if not call.ref.candidates:
            continue
        if not names.isdisjoint(call.ref.candidates) or any(
            (prefixes and symbol.value.startswith(prefixes))
            or (
                effect is not None
                and (entry := context.catalog.entries.get(symbol)) is not None
                and effect in entry.effects
            )
            for symbol in call.ref.candidates
        ):
            uncertain.append(call.id)
    if not uncertain:
        return None
    return RuleEvaluation(
        rule_id,
        target,
        RuleVerdict.INDETERMINATE,
        (),
        EvaluationReason(
            "uncertain_symbol",
            "Could not resolve the call symbol required by this rule.",
            call_ids=tuple(uncertain),
        ),
    )


def module_call_result(
    rule_id: RuleId,
    target: RuleTargetRef,
    findings: Sequence[Finding],
    uncertainty: RuleEvaluation | None,
    *,
    extra_gap: EvaluationReason | None = None,
    applicable: bool = True,
) -> RuleEvaluation:
    """Preserve confirmed violations even when a different call cannot be checked."""
    gaps: tuple[EvaluationReason, ...] = (
        (uncertainty.reason,) if uncertainty and uncertainty.reason else ()
    )
    if extra_gap is not None and extra_gap not in gaps:
        gaps += (extra_gap,)
    if findings:
        return RuleEvaluation(
            rule_id, target, RuleVerdict.FAIL, tuple(findings), coverage_gaps=gaps
        )
    if gaps:
        return RuleEvaluation(
            rule_id, target, RuleVerdict.INDETERMINATE, (), gaps[0], coverage_gaps=gaps[1:]
        )
    verdict = RuleVerdict.PASS if applicable else RuleVerdict.NOT_APPLICABLE
    return RuleEvaluation(rule_id, target, verdict, ())


def unresolved_target_call_evaluation(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    call_id: FactId,
    candidates: tuple[SymbolId, ...],
) -> RuleEvaluation | None:
    """Return indeterminate only when the current call target may be relevant."""
    call = context.model.call(call_id)
    if call.ref.state is ResolutionState.RESOLVED:
        return None
    names = frozenset(candidates)
    if call.ref.symbol in names or names.intersection(call.ref.candidates):
        return RuleEvaluation(
            rule_id,
            target,
            RuleVerdict.INDETERMINATE,
            (),
            EvaluationReason(
                "uncertain_symbol", "Could not resolve the call symbol required by this rule."
            ),
        )
    return None


def unresolved_effect_evaluation(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    call_id: FactId,
    effects: frozenset[Effect],
    *,
    transitive: bool = False,
) -> RuleEvaluation | None:
    """Propagate catalog-relevant symbol and bounded callback-effect uncertainty.

    Written call text is deliberately not consulted: unresolved and dynamic
    references have no semantic identity unless the resolver preserved a
    candidate set that intersects the configured catalog effect.
    """
    call = context.model.call(call_id)
    direct = context.effect_of(call)
    if not direct.effects.isdisjoint(effects):
        return None
    summary = context.function_summary(call.ref.symbol)
    uncertain = context.callback_effects(call)
    if summary is not None:
        uncertain = uncertain | summary.uncertain_effects
    if not uncertain.isdisjoint(effects):
        return RuleEvaluation(
            rule_id,
            target,
            RuleVerdict.INDETERMINATE,
            (),
            EvaluationReason(
                "callback_effect",
                "Could not determine how a callback with risky effects is executed.",
            ),
        )
    if transitive and (call.ref.candidates or summary is not None):
        relevant = context.candidate_effects.relevant(context.model, call, effects)
    else:
        relevant = any(
            (entry := context.canonical_catalog.entries.get(context.model.canonical_symbol(symbol)))
            is not None
            and not entry.effects.isdisjoint(effects)
            for symbol in call.ref.candidates
        )
    if relevant:
        return RuleEvaluation(
            rule_id,
            target,
            RuleVerdict.INDETERMINATE,
            (),
            EvaluationReason(
                "uncertain_effect", "Could not resolve the effect target required by this rule."
            ),
        )
    return None


def unresolved_use_evaluation(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    module_id: ModuleId,
    candidates: tuple[SymbolId, ...],
) -> RuleEvaluation | None:
    """Propagate uncertain use edges only when resolver candidates are relevant."""
    names = frozenset(candidates)
    for edge in context.model.uses(module_id):
        if edge.ref.state is ResolutionState.RESOLVED:
            continue
        if edge.ref.symbol in names or names.intersection(edge.ref.candidates):
            return RuleEvaluation(
                rule_id,
                target,
                RuleVerdict.INDETERMINATE,
                (),
                EvaluationReason(
                    "uncertain_symbol",
                    "Could not resolve the referenced symbol required by this rule.",
                ),
            )
    return None


def unresolved_import_evaluation(
    rule_id: RuleId,
    target: RuleTargetRef,
    context: PolicyContext,
    module_id: ModuleId,
    prefixes: tuple[ModuleId, ...],
) -> RuleEvaluation | None:
    """Propagate only unresolved imports participating in configured boundaries."""
    for item in context.model.unresolved_imports():
        if item.importer != module_id:
            continue
        if any(
            fact.imported_module_name == item.written_name
            for fact in context.model.module(module_id).imports
        ):
            # The import syntax itself is sufficient for prefix-based policies.
            continue
        if any(
            item.written_name == prefix.value or item.written_name.startswith(f"{prefix.value}.")
            for prefix in prefixes
        ):
            return RuleEvaluation(
                rule_id,
                target,
                RuleVerdict.INDETERMINATE,
                (),
                EvaluationReason(
                    "uncertain_import", "Could not resolve the import edge required by this rule."
                ),
            )
    return None


def build_policy_finding(
    rule_id: RuleId,
    module_id: ModuleId,
    enclosing_symbol: SymbolId,
    subject: FindingSubject,
    location: SourceRange,
    message_key: str,
    kind: str,
    rule_version: int = 1,
) -> Finding:
    return build_finding(
        rule_id=rule_id,
        rule_version=rule_version,
        module_id=module_id,
        enclosing_symbol=enclosing_symbol,
        subject=subject,
        normalized_subject=f"{kind}:{subject.value}",
        message_key=message_key,
        arguments=(("symbol", enclosing_symbol.value), ("missing", kind)),
        location=location,
        evidence=(EvidenceItem("symbol", enclosing_symbol.value), EvidenceItem("missing", kind)),
    )


def build_finding(
    *,
    rule_id: RuleId,
    rule_version: int,
    module_id: ModuleId,
    enclosing_symbol: SymbolId | None,
    subject: FindingSubject,
    normalized_subject: str,
    message_key: str,
    arguments: tuple[tuple[str, ScalarValue], ...],
    location: SourceRange,
    evidence: tuple[EvidenceItem, ...],
    related_locations: tuple[RelatedLocation, ...] = (),
) -> Finding:
    evidence_key = "|".join(f"{item.key}={item.value}" for item in evidence)
    return Finding(
        rule_id=rule_id,
        rule_version=rule_version,
        module_id=module_id,
        enclosing_symbol=enclosing_symbol,
        subject=subject,
        message_key=message_key,
        arguments=FrozenMap(arguments),
        primary_location=location,
        related_locations=related_locations,
        evidence=evidence,
        fingerprint=make_fingerprint(
            rule_id=rule_id,
            rule_version=rule_version,
            module_id=module_id,
            enclosing_symbol=enclosing_symbol,
            normalized_subject=normalized_subject,
            evidence_key=evidence_key,
        ),
    )
