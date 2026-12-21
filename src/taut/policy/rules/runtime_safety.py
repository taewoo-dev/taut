from __future__ import annotations

from fnmatch import fnmatchcase

from taut.configuration.catalog import Effect, EffectResolutionState
from taut.configuration.manifest import Zone
from taut.domain.evaluations import (
    ChangeImpact,
    EvaluationReason,
    RuleTarget,
    RuleTargetRef,
)
from taut.domain.facts import AnalysisStage, CallFact, DecoratorFact, ResolutionState
from taut.domain.findings import EvidenceItem, Finding
from taut.domain.ids import FactId, RuleId, SymbolId
from taut.policy.context import PolicyContext
from taut.policy.rule import RuleDefinition, RuleEvaluation, RuleRequirements
from taut.policy.rules.helpers import (
    build_finding,
    module_call_result,
    module_fact_uncertainty,
    unresolved_call_evaluation,
    unresolved_effect_evaluation,
)

IMPORT_RULE_ID = RuleId("IMPORT002")
RUNTIME_RULE_ID = RuleId("RUNTIME001")
TRANSACTION_RULE_ID = RuleId("TX002")
RULE_VERSION = 2
_ALL_ZONES = frozenset({Zone("prod"), Zone("test"), Zone("migration"), Zone("script")})


def _resolved(call: CallFact) -> SymbolId | None:
    if call.ref.state is ResolutionState.RESOLVED:
        return call.ref.symbol
    return None


def _finding(rule_id: RuleId, call: CallFact, message_key: str, kind: str) -> Finding:
    symbol = call.ref.symbol.value if call.ref.symbol is not None else ""
    return build_finding(
        rule_id=rule_id,
        rule_version=RULE_VERSION,
        module_id=call.module_id,
        enclosing_symbol=call.enclosing_symbol,
        subject=call.id,
        normalized_subject=f"{kind}:{call.id.value}",
        message_key=message_key,
        arguments=(("call", symbol),),
        location=call.location,
        evidence=(EvidenceItem("call", symbol), EvidenceItem("kind", kind)),
    )


class DynamicImportRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("IMPORT002 requires a module target")
        uncertain = module_fact_uncertainty(IMPORT_RULE_ID, target, context, target.module_id)
        if uncertain is not None:
            return uncertain
        calls = context.model.module(target.module_id).calls
        forbidden = (SymbolId("builtins.__import__"), SymbolId("importlib.import_module"))
        uncertainty = unresolved_call_evaluation(
            IMPORT_RULE_ID, target, context, target.module_id, forbidden
        )
        findings = tuple(
            _finding(IMPORT_RULE_ID, call, "import.dynamic_import", "dynamic_import")
            for call in calls
            if _resolved(call) in forbidden
        )
        return module_call_result(IMPORT_RULE_ID, target, findings, uncertainty)


def _runtime_violation(
    symbol: SymbolId, inside_async: bool, patterns: tuple[str, ...]
) -> tuple[str, str] | None:
    if inside_async and symbol == SymbolId("asyncio.run"):
        return "runtime.asyncio_run", "asyncio_run"
    for pattern in patterns:
        if fnmatchcase(symbol.value, pattern):
            return "runtime.hidden_dispatch", pattern
    return None


class RuntimeShortcutRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("RUNTIME001 requires a module target")
        uncertain = module_fact_uncertainty(RUNTIME_RULE_ID, target, context, target.module_id)
        if uncertain is not None:
            return uncertain
        module = context.model.module(target.module_id)
        async_functions = {function.symbol_id for function in module.functions if function.is_async}
        patterns = context.policy.code.forbidden_runtime_calls
        findings: list[Finding] = []
        pending: list[FactId] = []
        for call in module.calls:
            inside_async = call.enclosing_symbol in async_functions
            symbol = _resolved(call)
            if symbol is not None:
                violation = _runtime_violation(symbol, inside_async, patterns)
                if violation is not None:
                    findings.append(_finding(RUNTIME_RULE_ID, call, *violation))
            elif any(
                _runtime_violation(candidate, inside_async, patterns)
                for candidate in call.ref.candidates
            ):
                pending.append(call.id)
        gap = None
        if pending:
            gap = EvaluationReason(
                "uncertain_symbol", "Could not resolve a possible runtime shortcut.", tuple(pending)
            )
        return module_call_result(RUNTIME_RULE_ID, target, findings, None, extra_gap=gap)


_ATOMIC = SymbolId("tortoise.transactions.atomic")
_TRANSACTION_CONTEXTS = frozenset(
    {
        SymbolId("sqlalchemy.ext.asyncio.AsyncSession.begin"),
        SymbolId("sqlalchemy.ext.asyncio.AsyncSession.begin_nested"),
        _ATOMIC,
        SymbolId("tortoise.transactions.in_transaction"),
    }
)
_EXTERNAL = frozenset({Effect.EXTERNAL_CALL})


def _atomic_functions(decorators: tuple[DecoratorFact, ...]) -> dict[SymbolId, ResolutionState]:
    scopes: dict[SymbolId, ResolutionState] = {}
    for decorator in decorators:
        if decorator.ref.symbol == _ATOMIC:
            scopes[decorator.decorated_symbol] = ResolutionState.RESOLVED
        elif _ATOMIC in decorator.ref.candidates:
            scopes.setdefault(decorator.decorated_symbol, ResolutionState.CONDITIONAL)
    return scopes


def _transaction_scope(
    call: CallFact,
    context: PolicyContext,
    contexts: frozenset[SymbolId],
    atomic: dict[SymbolId, ResolutionState],
) -> ResolutionState | None:
    enclosing = atomic.get(call.enclosing_symbol) if call.enclosing_symbol else None
    if enclosing is ResolutionState.RESOLVED:
        return enclosing
    for item in call.enclosing_contexts:
        if context.symbol_in(item.symbol, contexts):
            return ResolutionState.RESOLVED
        if any(context.symbol_in(symbol, contexts) for symbol in item.candidates):
            enclosing = ResolutionState.CONDITIONAL
    return enclosing


def _external_call_state(
    call: CallFact, target: RuleTargetRef, context: PolicyContext
) -> ResolutionState | None:
    resolution = context.transitive_effect_of(call)
    if context.indexes.is_logged_external_call(call) or (
        resolution.state is EffectResolutionState.MATCHED
        and Effect.EXTERNAL_CALL in resolution.effects
    ):
        return ResolutionState.RESOLVED
    if any(
        symbol in context.indexes.logged_external_call_symbols
        or symbol.value.startswith(context.indexes.logged_external_call_prefixes)
        for symbol in call.ref.candidates
    ):
        return ResolutionState.CONDITIONAL
    uncertain = unresolved_effect_evaluation(
        TRANSACTION_RULE_ID, target, context, call.id, _EXTERNAL, transitive=True
    )
    return ResolutionState.CONDITIONAL if uncertain is not None else None


class ExternalCallTransactionRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("TX002 requires a module target")
        uncertain = module_fact_uncertainty(TRANSACTION_RULE_ID, target, context, target.module_id)
        if uncertain is not None:
            return uncertain
        contexts = _TRANSACTION_CONTEXTS.union(
            context.policy.transaction_session_providers,
            context.policy.transaction_boundary_contexts,
        )
        findings: list[Finding] = []
        pending: list[FactId] = []
        module = context.model.module(target.module_id)
        atomic = _atomic_functions(module.decorators)
        for call in module.calls:
            scope = _transaction_scope(call, context, contexts, atomic)
            if scope is None:
                continue
            external = _external_call_state(call, target, context)
            if external is None:
                continue
            if scope is ResolutionState.RESOLVED and external is ResolutionState.RESOLVED:
                findings.append(
                    _finding(
                        TRANSACTION_RULE_ID,
                        call,
                        "transaction.external_call_while_open",
                        "external_call",
                    )
                )
            else:
                pending.append(call.id)
        gap = None
        if pending:
            gap = EvaluationReason(
                "uncertain_effect",
                "Could not determine if an external call runs inside a transaction.",
                tuple(pending),
            )
        return module_call_result(TRANSACTION_RULE_ID, target, findings, None, extra_gap=gap)


def runtime_rule_definitions() -> tuple[RuleDefinition, RuleDefinition, RuleDefinition]:
    requirements = RuleRequirements(frozenset(), AnalysisStage.FACTS_READY, False, False)
    return (
        RuleDefinition(
            IMPORT_RULE_ID,
            RULE_VERSION,
            "No dynamic imports",
            "Do not hide production dependencies with import_module or __import__.",
            RuleTarget.MODULE,
            requirements,
            ChangeImpact.DEPENDENTS,
            DynamicImportRule(),
            ("tests/fixtures/rules/runtime/import_compliant.py",),
            ("tests/fixtures/rules/runtime/import_violation.py",),
            applies_to_zones=_ALL_ZONES,
        ),
        RuleDefinition(
            RUNTIME_RULE_ID,
            RULE_VERSION,
            "No unapproved execution shortcuts",
            (
                "Use approved execution paths instead of asyncio.run or configured "
                "execution shortcuts."
            ),
            RuleTarget.MODULE,
            requirements,
            ChangeImpact.DEPENDENTS,
            RuntimeShortcutRule(),
            ("tests/fixtures/rules/runtime/call_compliant.py",),
            ("tests/fixtures/rules/runtime/call_violation.py",),
            applies_to_zones=_ALL_ZONES,
        ),
        RuleDefinition(
            TRANSACTION_RULE_ID,
            RULE_VERSION,
            "No external calls during DB transactions",
            "Close DB sessions and transactions before calling external systems.",
            RuleTarget.MODULE,
            requirements,
            ChangeImpact.DEPENDENTS,
            ExternalCallTransactionRule(),
            ("tests/fixtures/rules/runtime/transaction_compliant.py",),
            ("tests/fixtures/rules/runtime/transaction_violation.py",),
        ),
    )
