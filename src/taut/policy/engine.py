from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from itertools import groupby
from typing import Protocol

from taut.configuration.manifest import Zone
from taut.domain.evaluations import (
    ChangeImpact,
    EvaluationReason,
    RuleLevel,
    RuleTarget,
    RuleTargetRef,
    RuleVerdict,
)
from taut.domain.facts import AnalysisStage, CompletenessState, ResolutionState
from taut.domain.findings import Finding
from taut.domain.ids import ModuleId, RuleId
from taut.domain.issues import EngineIssue, EngineIssueKind
from taut.domain.reports import CoverageIssue, CoverageReport
from taut.policy.call_risks import call_risks
from taut.policy.context import PolicyContext
from taut.policy.effect_reuse import equivalent_effect_modules, supports_effect_reuse
from taut.policy.registry import RuleRegistry
from taut.policy.rule import RuleEvaluation, RuleRequirements
from taut.policy.scheduler import RuleScheduler

_RegistryEntry = tuple[object, ...]
_RegistryIdentity = tuple[_RegistryEntry, ...]


class ChangeView(Protocol):
    @property
    def touched(self) -> frozenset[ModuleId]: ...


class ImpactView(Protocol):
    @property
    def impacted(self) -> frozenset[ModuleId]: ...


_STAGE_ORDER = {
    AnalysisStage.DISCOVERED: 0,
    AnalysisStage.PARSED: 1,
    AnalysisStage.INDEXED: 2,
    AnalysisStage.RESOLVED: 3,
    AnalysisStage.FACTS_READY: 4,
    AnalysisStage.FAILED: -1,
}


@dataclass(frozen=True)
class PolicyRunResult:
    evaluations: tuple[RuleEvaluation, ...]
    findings: tuple[Finding, ...]
    engine_issues: tuple[EngineIssue, ...]
    coverage: CoverageReport
    approval_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class IncrementalState:
    reused_evaluations: int
    evaluated_evaluations: int
    full_rerun: bool
    registry_identity: _RegistryIdentity


@dataclass(frozen=True)
class IncrementalPolicyResult:
    result: PolicyRunResult
    state: IncrementalState


@dataclass(frozen=True)
class _Execution:
    result: PolicyRunResult
    reused: int
    evaluated: int


class PolicyEngine:
    def __init__(self, registry: RuleRegistry, scheduler: RuleScheduler | None = None) -> None:
        self._registry = registry
        self._scheduler = scheduler or RuleScheduler()

    def run(self, context: PolicyContext) -> PolicyRunResult:
        return self._execute(context).result

    def run_tracked(self, context: PolicyContext) -> IncrementalPolicyResult:
        execution = self._execute(context)
        return IncrementalPolicyResult(
            execution.result,
            IncrementalState(
                0,
                execution.evaluated,
                True,
                self._registry_identity(),
            ),
        )

    def run_incremental(
        self,
        context: PolicyContext,
        prior_context: PolicyContext,
        prior_result: PolicyRunResult | IncrementalPolicyResult,
        changes: ChangeView,
        impact_graph: ImpactView,
    ) -> IncrementalPolicyResult:
        if not isinstance(prior_result, IncrementalPolicyResult):
            return self.run_tracked(context)
        previous = prior_result.result
        identity = self._registry_identity()
        touched = changes.touched
        if (
            prior_result.state.registry_identity != identity
            or previous.engine_issues
            or not self._safe_context(context, prior_context, touched)
        ):
            return self.run_tracked(context)
        if not touched:
            return IncrementalPolicyResult(
                previous,
                IncrementalState(
                    len(previous.evaluations),
                    0,
                    False,
                    identity,
                ),
            )
        effect_rules = frozenset(
            rule_id
            for rule_id, definition in self._registry.definitions.items()
            if supports_effect_reuse(definition)
            and (setting := context.policy.rules.get(rule_id)) is not None
            and setting.level is not RuleLevel.OFF
        )
        impacted = impact_graph.impacted
        candidates = impacted - touched
        effect_targets = impacted
        if effect_rules and candidates:
            effect_targets = impacted - equivalent_effect_modules(
                context, prior_context, candidates, previous.findings
            )

        # One immutable selection per impact class, shared by filtering and scheduling.
        # Recomputing the set difference per call target is quadratic on shared edits.
        target_modules: dict[RuleId, frozenset[ModuleId]] = {}
        for rule_id, definition in self._registry.definitions.items():
            if definition.change_impact is ChangeImpact.SELF:
                target_modules[rule_id] = touched
            elif definition.change_impact is ChangeImpact.DEPENDENTS:
                target_modules[rule_id] = effect_targets if rule_id in effect_rules else impacted

        # _execute emits a contiguous, ordered run of evaluations for every rule.
        # Project-wide rules have no selection and are always rescheduled in full.
        reuse_by_rule: dict[RuleId, list[RuleEvaluation]] = {}
        for rule_id, group in groupby(previous.evaluations, key=lambda item: item.rule_id):
            invalidated = target_modules.get(rule_id)
            if invalidated is not None:
                reuse_by_rule[rule_id] = [
                    item
                    for item in group
                    if (module := item.target.module_id) is not None and module not in invalidated
                ]
        execution = self._execute(context, target_modules, reuse_by_rule)
        return IncrementalPolicyResult(
            execution.result,
            IncrementalState(
                execution.reused,
                execution.evaluated,
                False,
                identity,
            ),
        )

    # Explicit alias for callers that name the operation after its evaluation
    # semantics rather than the ordinary ``run`` API.
    evaluate_incremental = run_incremental

    def _safe_context(
        self,
        context: PolicyContext,
        prior: PolicyContext,
        touched: frozenset[ModuleId],
    ) -> bool:
        if (
            context.policy != prior.policy
            or context.catalog != prior.catalog
            or context.model.capabilities() != prior.model.capabilities()
            or self._project_complete(context) != self._project_complete(prior)
        ):
            return False
        current_modules = set(context.model.modules())
        prior_modules = set(prior.model.modules())
        if (current_modules ^ prior_modules).difference(touched):
            return False
        for module_id in (current_modules & prior_modules).difference(touched):
            if (
                context.classification.get(module_id) != prior.classification.get(module_id)
                or context.model.module(module_id).completeness
                != prior.model.module(module_id).completeness
            ):
                return False
        return True

    @staticmethod
    def _project_complete(context: PolicyContext) -> bool:
        return all(
            context.model.module(module_id).completeness.state is CompletenessState.COMPLETE
            for module_id in context.model.modules()
        )

    def _registry_identity(self) -> _RegistryIdentity:
        return tuple(
            (
                rule_id,
                definition.behavior_version,
                definition.target,
                definition.change_impact,
                definition.requirements,
                definition.applies_to_zones,
                definition.default_level,
                definition.implementation.__class__.__module__,
                definition.implementation.__class__.__qualname__,
            )
            for rule_id, definition in self._registry.definitions.items()
        )

    def _execute(
        self,
        context: PolicyContext,
        target_modules: Mapping[RuleId, frozenset[ModuleId]] | None = None,
        prior_by_rule: Mapping[RuleId, list[RuleEvaluation]] | None = None,
    ) -> _Execution:
        evaluations: list[RuleEvaluation] = []
        reuse_by_rule: Mapping[RuleId, list[RuleEvaluation]] = prior_by_rule or {}
        reused = 0
        issues: list[EngineIssue] = []
        enabled_rules = 0
        target_cache: dict[
            tuple[RuleTarget, frozenset[Zone], frozenset[ModuleId] | None],
            tuple[RuleTargetRef, ...],
        ] = {}
        project_is_complete = all(
            context.model.module(module_id).completeness.state is CompletenessState.COMPLETE
            for module_id in context.model.modules()
        )
        capabilities = context.model.capabilities()
        for rule_id, definition in self._registry.definitions.items():
            setting = context.policy.rules.get(rule_id)
            if setting is None or setting.level is RuleLevel.OFF:
                continue
            enabled_rules += 1
            selected_modules = target_modules.get(rule_id) if target_modules is not None else None
            applies_to_zones = context.policy.rule_zones.get(rule_id, definition.applies_to_zones)
            target_key = (definition.target, applies_to_zones, selected_modules)
            targets = target_cache.get(target_key)
            if targets is None:
                targets = (
                    self._scheduler.targets_for(definition, context, applies_to_zones)
                    if selected_modules is None
                    else self._scheduler.targets_for_modules(
                        definition, context, selected_modules, applies_to_zones
                    )
                )
                target_cache[target_key] = targets
            previous = reuse_by_rule.get(rule_id, ())
            reused += len(previous)
            rule_evaluations = list(previous)
            shared_reason = self._missing_shared_requirement(
                definition.requirements,
                capabilities,
                project_is_complete,
            )
            for target in targets:
                reason = shared_reason or self._missing_target_requirement(
                    definition.requirements,
                    target,
                    context,
                )
                if reason is not None:
                    rule_evaluations.append(
                        RuleEvaluation(
                            rule_id,
                            target,
                            RuleVerdict.INDETERMINATE,
                            (),
                            reason,
                        )
                    )
                    continue
                try:
                    evaluation = definition.implementation.evaluate(target, context)
                    if evaluation.rule_id != rule_id or evaluation.target != target:
                        raise ValueError("rule returned a mismatched id or target")
                    rule_evaluations.append(evaluation)
                except Exception as error:
                    rule_evaluations.append(
                        RuleEvaluation(
                            rule_id,
                            target,
                            RuleVerdict.INDETERMINATE,
                            (),
                            EvaluationReason(
                                "rule_failure",
                                "An error prevented this rule from reaching a decision.",
                            ),
                        )
                    )
                    issues.append(
                        EngineIssue(
                            code="RULE_FAILURE",
                            kind=EngineIssueKind.RULE_FAILURE,
                            message=f"Could not complete rule {rule_id.value}.",
                            location=None,
                            cause=error.__class__.__name__,
                        )
                    )
            if type(self._scheduler) is not RuleScheduler:
                rule_evaluations.sort(key=lambda item: item.target)
            elif previous and targets:
                # Both runs are target-sorted and cover disjoint modules. A stable
                # module sort preserves symbol/call order within each module.
                rule_evaluations.sort(
                    key=lambda item: item.target.module_id.value if item.target.module_id else ""
                )
            evaluations.extend(rule_evaluations)
        # Registry iteration and scheduler targets are already deterministic and sorted.
        ordered = tuple(evaluations)
        findings = tuple(
            sorted(
                (finding for evaluation in ordered for finding in evaluation.findings),
                key=lambda finding: (
                    finding.primary_location.path.value,
                    finding.primary_location.start_line,
                    finding.primary_location.start_column,
                    finding.rule_id.value,
                    finding.fingerprint.value,
                ),
            )
        )
        coverage = _coverage(enabled_rules, ordered, context, self._registry)
        approval_keys = tuple(
            sorted({key for evaluation in ordered for key in evaluation.approval_keys})
        )
        result = PolicyRunResult(ordered, findings, tuple(issues), coverage, approval_keys)
        return _Execution(result, reused, len(ordered) - reused)

    @staticmethod
    def _missing_shared_requirement(
        requirements: RuleRequirements,
        capabilities: frozenset[str],
        project_is_complete: bool,
    ) -> EvaluationReason | None:
        missing_capabilities = requirements.capabilities.difference(capabilities)
        if missing_capabilities:
            return EvaluationReason(
                "missing_capability",
                "Missing analysis capabilities required by this rule: "
                + ", ".join(sorted(missing_capabilities)),
            )
        if requirements.needs_complete_project and not project_is_complete:
            return EvaluationReason(
                "incomplete_project",
                "Whole-project analysis is incomplete.",
            )
        return None

    @staticmethod
    def _missing_target_requirement(
        requirements: RuleRequirements,
        target: RuleTargetRef,
        context: PolicyContext,
    ) -> EvaluationReason | None:
        if target.kind is not RuleTarget.PROJECT and target.module_id is not None:
            completeness = context.model.module(target.module_id).completeness
            if _STAGE_ORDER[completeness.stage] < _STAGE_ORDER[requirements.minimum_stage]:
                return EvaluationReason(
                    "insufficient_analysis",
                    "The analysis stage required by this rule has not completed.",
                )
        if requirements.needs_resolved_symbols and target.fact_id is not None:
            call = context.model.call(target.fact_id)
            if call.ref.state is not ResolutionState.RESOLVED:
                return EvaluationReason(
                    "unresolved_symbol",
                    "Could not resolve the call target.",
                )
        return None


def _coverage(
    enabled_rules: int,
    evaluations: tuple[RuleEvaluation, ...],
    context: PolicyContext,
    registry: RuleRegistry,
) -> CoverageReport:
    verdicts = tuple(evaluation.verdict for evaluation in evaluations)
    skipped = tuple(
        CoverageIssue(
            evaluation.rule_id,
            evaluation.target,
            evaluation.reason,
            context.policy.setting(evaluation.rule_id).level,
        )
        for evaluation in evaluations
        if evaluation.verdict is RuleVerdict.INDETERMINATE and evaluation.reason is not None
    )
    gaps = tuple(
        CoverageIssue(
            evaluation.rule_id,
            evaluation.target,
            gap,
            context.policy.setting(evaluation.rule_id).level,
        )
        for evaluation in evaluations
        for gap in evaluation.coverage_gaps
    )
    return CoverageReport(
        enabled_rules=enabled_rules,
        total_targets=len(evaluations),
        passed=verdicts.count(RuleVerdict.PASS),
        failed=verdicts.count(RuleVerdict.FAIL),
        not_applicable=verdicts.count(RuleVerdict.NOT_APPLICABLE),
        indeterminate=verdicts.count(RuleVerdict.INDETERMINATE),
        skipped=skipped,
        gaps=gaps,
        call_risks=call_risks(context, registry, skipped + gaps),
        rule_levels=tuple(
            (rule_id, setting.level)
            for rule_id, setting in context.policy.rules.items()
            if setting.level is not RuleLevel.OFF
        ),
    )
