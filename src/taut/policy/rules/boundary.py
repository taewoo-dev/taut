from __future__ import annotations

from fnmatch import fnmatchcase

from taut.configuration.effective_policy import ImportBoundary
from taut.domain.evaluations import (
    ChangeImpact,
    EvaluationReason,
    RuleTarget,
    RuleTargetRef,
    RuleVerdict,
)
from taut.domain.facts import AnalysisStage, CallFact, GuardKind, ImportFact, ResolutionState
from taut.domain.findings import EvidenceItem, Finding
from taut.domain.ids import FactId, ModuleId, RuleId, SymbolId
from taut.policy.context import PolicyContext
from taut.policy.rule import RuleDefinition, RuleEvaluation, RuleRequirements
from taut.policy.rules.helpers import build_finding, module_call_result, module_fact_uncertainty

RULE_ID = RuleId("BOUNDARY001")
RULE_VERSION = 4


def _matches_prefix(import_fact: ImportFact, prefix: ModuleId) -> bool:
    imported = import_fact.imported_module_name
    return imported == prefix.value or imported.startswith(f"{prefix.value}.")


def _finding(
    import_fact: ImportFact,
    boundary: ImportBoundary,
    prefix: ModuleId,
    role: str,
) -> Finding:
    imported = import_fact.imported_module_name
    return build_finding(
        rule_id=RULE_ID,
        rule_version=RULE_VERSION,
        module_id=import_fact.module_id,
        enclosing_symbol=import_fact.enclosing_symbol,
        subject=import_fact.id,
        normalized_subject=(
            f"{boundary.name}:{role}:{prefix.value}:{imported}:{import_fact.id.value}"
        ),
        message_key="boundary.forbidden_import",
        arguments=(("role", role), ("imported", imported), ("boundary", boundary.name)),
        location=import_fact.location,
        evidence=(
            EvidenceItem("boundary", boundary.name),
            EvidenceItem("role", role),
            EvidenceItem("imported", imported),
            EvidenceItem("forbidden_prefix", prefix.value),
        ),
    )


def _matching_pattern(symbol: SymbolId, boundary: ImportBoundary) -> str | None:
    # Patterns belong to the configuration. Only the resolver supplies symbols.
    return next(
        (pattern for pattern in boundary.forbidden_calls if fnmatchcase(symbol.value, pattern)),
        None,
    )


def _call_finding(
    call: CallFact,
    boundary: ImportBoundary,
    pattern: str,
    role: str,
) -> Finding:
    return build_finding(
        rule_id=RULE_ID,
        rule_version=RULE_VERSION,
        module_id=call.module_id,
        enclosing_symbol=call.enclosing_symbol,
        subject=call.id,
        normalized_subject=f"{boundary.name}:{role}:{pattern}:{call.id.value}",
        message_key="boundary.forbidden_call",
        arguments=(("role", role), ("call", call.ref.written_name), ("boundary", boundary.name)),
        location=call.location,
        evidence=(
            EvidenceItem("boundary", boundary.name),
            EvidenceItem("role", role),
            EvidenceItem("call", call.ref.written_name),
            EvidenceItem("forbidden_pattern", pattern),
        ),
    )


def _forbidden_imports(
    imports: tuple[ImportFact, ...], boundaries: tuple[ImportBoundary, ...], role: str
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, int, int]] = set()
    for import_fact in imports:
        if import_fact.context.guard is GuardKind.TYPE_CHECKING_ONLY:
            continue
        for boundary in boundaries:
            prefix = next(
                (item for item in boundary.forbidden_imports if _matches_prefix(import_fact, item)),
                None,
            )
            if prefix is not None:
                key = (
                    boundary.name,
                    prefix.value,
                    import_fact.location.start_line,
                    import_fact.location.start_column,
                )
                if key in seen:
                    continue
                seen.add(key)
                findings.append(_finding(import_fact, boundary, prefix, role))
    return findings


def _forbidden_calls(
    calls: tuple[CallFact, ...], boundaries: tuple[ImportBoundary, ...], role: str
) -> tuple[list[Finding], EvaluationReason | None]:
    findings: list[Finding] = []
    uncertain: list[FactId] = []
    call_boundaries = tuple(boundary for boundary in boundaries if boundary.forbidden_calls)
    if not call_boundaries:
        return findings, None
    for call in calls:
        if call.ref.state is not ResolutionState.RESOLVED or call.ref.symbol is None:
            if any(
                _matching_pattern(candidate, boundary) is not None
                for candidate in call.ref.candidates
                for boundary in call_boundaries
            ):
                uncertain.append(call.id)
            continue
        for boundary in call_boundaries:
            pattern = _matching_pattern(call.ref.symbol, boundary)
            if pattern is not None:
                findings.append(_call_finding(call, boundary, pattern, role))
    if not uncertain:
        return findings, None
    return findings, EvaluationReason(
        "uncertain_symbol",
        "Could not resolve the call symbol required by this rule.",
        call_ids=tuple(uncertain),
    )


class ForbiddenImportRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("BOUNDARY001 requires a module target")
        if not context.policy.import_boundaries:
            return RuleEvaluation(RULE_ID, target, RuleVerdict.NOT_APPLICABLE, ())
        classification = context.classification.get(target.module_id)
        if classification.role is None:
            return RuleEvaluation(
                RULE_ID,
                target,
                RuleVerdict.INDETERMINATE,
                (),
                EvaluationReason("missing_role", "No role is assigned to this file."),
            )
        boundaries = tuple(
            boundary
            for boundary in context.policy.import_boundaries
            if classification.role in boundary.roles
        )
        if not boundaries:
            return RuleEvaluation(RULE_ID, target, RuleVerdict.NOT_APPLICABLE, ())
        uncertainty = module_fact_uncertainty(RULE_ID, target, context, target.module_id)
        if uncertainty is not None:
            return uncertainty
        module = context.model.module(target.module_id)
        role = classification.role.value
        findings = _forbidden_imports(module.imports, boundaries, role)
        call_findings, gap = _forbidden_calls(module.calls, boundaries, role)
        findings.extend(call_findings)
        return module_call_result(RULE_ID, target, findings, None, extra_gap=gap)


def boundary_rule_definition() -> RuleDefinition:
    return RuleDefinition(
        id=RULE_ID,
        behavior_version=RULE_VERSION,
        title="Forbidden imports and calls by role",
        help="Access forbidden modules and functions through the allowed layers for this role.",
        target=RuleTarget.MODULE,
        requirements=RuleRequirements(frozenset(), AnalysisStage.FACTS_READY, False, False),
        change_impact=ChangeImpact.SELF,
        implementation=ForbiddenImportRule(),
        compliant_fixtures=("tests/fixtures/rules/boundary/compliant.py",),
        violation_fixtures=("tests/fixtures/rules/boundary/violation.py",),
    )
