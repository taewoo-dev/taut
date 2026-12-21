from __future__ import annotations

from dataclasses import dataclass

from taut.configuration.catalog import Effect, EffectResolutionState
from taut.configuration.manifest import Role, Zone
from taut.domain.evaluations import (
    ChangeImpact,
    EvaluationReason,
    RuleTarget,
    RuleTargetRef,
    RuleVerdict,
)
from taut.domain.facts import AnalysisStage, CallFact, GuardKind, ImportFact, ResolutionState
from taut.domain.findings import EvidenceItem, Finding, FindingSubject
from taut.domain.ids import FactId, ModuleId, RuleId, SymbolId
from taut.domain.location import SourceRange
from taut.policy.context import PolicyContext
from taut.policy.rule import RuleDefinition, RuleEvaluation, RuleRequirements
from taut.policy.rules.helpers import (
    build_finding,
    module_call_result,
    module_fact_uncertainty,
    unresolved_call_evaluation,
    unresolved_use_evaluation,
)

ENTRY_RULE_ID = RuleId("ENTRY001")
SERVICE_RULE_ID = RuleId("SERVICE001")
QUERY_RULE_ID = RuleId("QUERY001")
MODEL_RULE_ID = RuleId("MODEL001")
DEPENDENCY_RULE_ID = RuleId("DEPENDS001")
RULE_VERSION = 1
DEPENDENCY_RULE_VERSION = 2

_ALL_ZONES = frozenset({Zone("prod"), Zone("test"), Zone("migration"), Zone("script")})
_QUERY_DML_NAMES = frozenset({"delete", "insert", "update"})


def _role_version(rule_id: RuleId) -> int:
    return 2 if rule_id in {ENTRY_RULE_ID, QUERY_RULE_ID} else RULE_VERSION


def matches_module_prefix(name: str, prefixes: tuple[ModuleId, ...]) -> ModuleId | None:
    return next(
        (
            prefix
            for prefix in prefixes
            if name == prefix.value or name.startswith(f"{prefix.value}.")
        ),
        None,
    )


def _symbol_in_modules(call: CallFact, modules: tuple[ModuleId, ...]) -> ModuleId | None:
    symbol = call.ref.symbol
    if symbol is None:
        return None
    return matches_module_prefix(symbol.value, modules)


def _database_primitive(call: CallFact, context: PolicyContext) -> str | None:
    statement = context.matching_symbol(
        call.ref.symbol, context.policy.boundaries.database_statement_calls
    )
    if statement is not None:
        return statement.value
    database = context.database_query(call.id)
    return (
        f"{database.provider}:{database.operation}"
        if database is not None and database.confidence is ResolutionState.RESOLVED
        else None
    )


def _external_call(call: CallFact, context: PolicyContext) -> str | None:
    module = _symbol_in_modules(call, context.policy.boundaries.external_modules)
    if module is not None:
        return module.value
    resolution = context.effect_of(call)
    if (
        resolution.state is EffectResolutionState.MATCHED
        and Effect.EXTERNAL_CALL in resolution.effects
    ):
        return call.ref.symbol.value if call.ref.symbol is not None else call.ref.written_name
    return None


def _argument_uses_symbol(
    call: CallFact, symbols: frozenset[SymbolId], context: PolicyContext
) -> SymbolId | None:
    return next(
        (
            symbol
            for argument in call.arguments
            for symbol in argument.value.symbols
            if context.symbol_in(symbol, symbols)
        ),
        None,
    )


def build_boundary_finding(
    rule_id: RuleId,
    *,
    module_id: ModuleId,
    subject: FindingSubject,
    enclosing_symbol: SymbolId | None,
    location: SourceRange,
    message_key: str,
    kind: str,
    value: str,
    rule_version: int = RULE_VERSION,
) -> Finding:
    return build_finding(
        rule_id=rule_id,
        rule_version=rule_version,
        module_id=module_id,
        enclosing_symbol=enclosing_symbol,
        subject=subject,
        normalized_subject=f"{kind}:{value}:{subject}",
        message_key=message_key,
        arguments=(("kind", kind), ("value", value)),
        location=location,
        evidence=(EvidenceItem("kind", kind), EvidenceItem("value", value)),
    )


def boundary_result(
    rule_id: RuleId,
    target: RuleTargetRef,
    findings: list[Finding],
) -> RuleEvaluation:
    verdict = RuleVerdict.FAIL if findings else RuleVerdict.PASS
    return RuleEvaluation(rule_id, target, verdict, tuple(findings))


@dataclass(frozen=True)
class _RoleBoundaryRule:
    rule_id: RuleId
    roles_attribute: str
    mode: str

    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError(f"{self.rule_id.value} requires a module target")
        role = context.classification.get(target.module_id).role
        roles: frozenset[Role] = getattr(context.policy.boundaries, self.roles_attribute)
        if role is None or role not in roles:
            return RuleEvaluation(self.rule_id, target, RuleVerdict.NOT_APPLICABLE, ())
        uncertainty = module_fact_uncertainty(self.rule_id, target, context, target.module_id)
        if uncertainty is not None:
            return uncertainty
        uncertainty = self._symbol_uncertainty(target, target.module_id, context)
        module = context.model.module(target.module_id)
        findings = self._import_findings(module.imports, context)
        pending: list[FactId] = []
        covered = frozenset(
            uncertainty.reason.call_ids if uncertainty and uncertainty.reason else ()
        )
        for call in module.calls:
            if call.ref.candidates:
                if call.id not in covered and self._candidate_violation(call, context):
                    pending.append(call.id)
                continue
            violation = self._call_violation(call, context)
            if violation is not None:
                findings.append(self._finding(call, "call", violation))
        gap = None
        if pending:
            gap = EvaluationReason(
                "uncertain_symbol", "Could not resolve a layer boundary call.", tuple(pending)
            )
        return module_call_result(self.rule_id, target, findings, uncertainty, extra_gap=gap)

    def _symbol_uncertainty(
        self, target: RuleTargetRef, module: ModuleId, context: PolicyContext
    ) -> RuleEvaluation | None:
        boundaries = context.policy.boundaries
        candidates = boundaries.dependency_injection_calls
        if not self._entry_kind_allowed("database", module, context):
            candidates += boundaries.database_statement_calls + boundaries.raw_sql_calls
        if not self._entry_kind_allowed("transport_exception", module, context):
            candidates += boundaries.transport_exception_calls
        if not self._entry_kind_allowed("external", module, context):
            candidates += boundaries.external_client_constructors
        return unresolved_call_evaluation(
            self.rule_id, target, context, module, candidates
        ) or unresolved_use_evaluation(self.rule_id, target, context, module, candidates)

    def _import_findings(
        self, imports: tuple[ImportFact, ...], context: PolicyContext
    ) -> list[Finding]:
        findings: list[Finding] = []
        for item in imports:
            if item.context.guard is GuardKind.TYPE_CHECKING_ONLY:
                continue
            violation = self._import_violation(item, context)
            if violation is not None:
                findings.append(self._finding(item, "import", violation))
        return findings

    def _finding(
        self, item: ImportFact | CallFact, source: str, violation: tuple[str, str]
    ) -> Finding:
        kind, value = violation
        return build_boundary_finding(
            self.rule_id,
            module_id=item.module_id,
            subject=item.id,
            enclosing_symbol=item.enclosing_symbol,
            location=item.location,
            message_key=f"layer.{self.mode}_{source}",
            kind=kind,
            value=value,
            rule_version=_role_version(self.rule_id),
        )

    def _candidate_violation(self, call: CallFact, context: PolicyContext) -> bool:
        if self.mode not in {"entry", "query"} or self._entry_kind_allowed(
            "external", call.module_id, context
        ):
            return False
        for symbol in call.ref.candidates:
            if self.mode == "query" and context.matching_symbol(
                symbol, context.policy.transaction_session_providers
            ):
                return True
            if matches_module_prefix(symbol.value, context.policy.boundaries.external_modules):
                return True
            entry = context.canonical_catalog.entries.get(context.model.canonical_symbol(symbol))
            if entry is not None and Effect.EXTERNAL_CALL in entry.effects:
                return True
        return False

    def _import_violation(self, item: ImportFact, context: PolicyContext) -> tuple[str, str] | None:
        boundaries = context.policy.boundaries
        rules = (
            ("database", boundaries.database_modules, {"entry"}),
            ("external", boundaries.external_modules, {"entry", "query", "model"}),
            ("transport", boundaries.transport_modules, {"service", "query", "model"}),
        )
        for kind, prefixes, modes in rules:
            if (
                self.mode in modes
                and matches_module_prefix(item.imported_module_name, prefixes)
                and not self._entry_kind_allowed(kind, item.module_id, context)
            ):
                return kind, item.imported_name
        if self.mode == "service" and _is_statement_import(
            item, boundaries.database_statement_calls
        ):
            return "database", item.imported_name
        if self.mode == "query" and _is_dml_import(item):
            return "write", item.imported_name
        return None

    def _entry_violation(self, call: CallFact, context: PolicyContext) -> tuple[str, str] | None:
        boundaries = context.policy.boundaries
        primitive = _database_primitive(call, context)
        if primitive is not None and not self._entry_kind_allowed(
            "database", call.module_id, context
        ):
            return "database", primitive
        provider = _argument_uses_symbol(
            call, context.policy.transaction_session_providers, context
        )
        if provider is not None and not self._entry_kind_allowed(
            "session", call.module_id, context
        ):
            return "session", provider.value
        exception = context.matching_symbol(call.ref.symbol, boundaries.transport_exception_calls)
        if exception is not None and not self._entry_kind_allowed(
            "transport_exception", call.module_id, context
        ):
            return "transport_exception", exception.value
        external = _external_call(call, context)
        if external is not None and not self._entry_kind_allowed(
            "external", call.module_id, context
        ):
            return "external", external
        return None

    @staticmethod
    def _query_violation(call: CallFact, context: PolicyContext) -> tuple[str, str] | None:
        boundaries = context.policy.boundaries
        database = context.database_query(call.id)
        if database is not None and database.is_write:
            return "write", f"{database.provider}:{database.operation}"
        symbol = call.ref.symbol
        if (
            symbol is not None
            and symbol.value.rsplit(".", maxsplit=1)[-1] in _QUERY_DML_NAMES
            and matches_module_prefix(symbol.value, boundaries.database_modules) is not None
        ):
            return "write", symbol.value
        if (
            context.matching_symbol(symbol, context.policy.transaction_session_providers)
            is not None
        ):
            return "session", call.ref.written_name
        return None

    def _call_violation(self, call: CallFact, context: PolicyContext) -> tuple[str, str] | None:
        if self.mode == "entry":
            return self._entry_violation(call, context)
        if self.mode == "service":
            primitive = _database_primitive(call, context)
            if primitive is not None:
                return "database", primitive
        if self.mode == "query":
            violation = self._query_violation(call, context)
            if violation is not None:
                return violation
        if self.mode in {"query", "model"}:
            external = _external_call(call, context)
            if external is not None:
                return "external", external
        if self.mode in {"service", "model"}:
            symbol = call.ref.symbol
            if symbol and matches_module_prefix(
                symbol.value, context.policy.boundaries.transport_modules
            ):
                return "transport", symbol.value
        return None

    def _entry_kind_allowed(self, kind: str, module_id: ModuleId, context: PolicyContext) -> bool:
        if self.mode != "entry":
            return False
        # The caller has already established that the module has this rule's entry role.
        role = context.classification.get(module_id).role
        return role is not None and kind in context.policy.boundaries.entry_allowed_kinds.get(
            role, frozenset()
        )


def _is_statement_import(import_fact: ImportFact, symbols: tuple[SymbolId, ...]) -> bool:
    statement_names = {symbol.value.rsplit(".", maxsplit=1)[-1] for symbol in symbols}
    return (
        matches_module_prefix(import_fact.imported_module_name, (ModuleId("sqlalchemy"),))
        is not None
        and import_fact.imported_name.rsplit(".", maxsplit=1)[-1] in statement_names
    )


def _is_dml_import(import_fact: ImportFact) -> bool:
    return (
        matches_module_prefix(import_fact.imported_module_name, (ModuleId("sqlalchemy"),))
        is not None
        and import_fact.imported_name.rsplit(".", maxsplit=1)[-1] in _QUERY_DML_NAMES
    )


class DependencyInjectionBoundaryRule:
    def evaluate(self, target: RuleTargetRef, context: PolicyContext) -> RuleEvaluation:
        if target.module_id is None:
            raise ValueError("DEPENDS001 requires a module target")
        role = context.classification.get(target.module_id).role
        if role is None:
            return RuleEvaluation(DEPENDENCY_RULE_ID, target, RuleVerdict.NOT_APPLICABLE, ())
        uncertainty = module_fact_uncertainty(DEPENDENCY_RULE_ID, target, context, target.module_id)
        if uncertainty is not None:
            return uncertainty
        uncertainty = unresolved_call_evaluation(
            DEPENDENCY_RULE_ID,
            target,
            context,
            target.module_id,
            context.policy.boundaries.dependency_injection_calls,
        )
        findings: list[Finding] = []
        matched = False
        calls = context.model.calls_in(target.module_id)
        calls_by_id = {call.id: call for call in calls}
        for call in calls:
            dependency = context.matching_symbol(
                call.ref.symbol, context.policy.boundaries.dependency_injection_calls
            )
            if dependency is None:
                continue
            matched = True
            if role in context.policy.boundaries.entry_roles or _dependency_registration(
                call, calls_by_id, role, context
            ):
                continue
            findings.append(
                build_boundary_finding(
                    DEPENDENCY_RULE_ID,
                    module_id=target.module_id,
                    subject=call.id,
                    enclosing_symbol=call.enclosing_symbol,
                    location=call.location,
                    message_key="dependency.outside_entry",
                    kind="dependency",
                    value=dependency.value,
                    rule_version=DEPENDENCY_RULE_VERSION,
                )
            )
        return module_call_result(
            DEPENDENCY_RULE_ID, target, findings, uncertainty, applicable=matched
        )


def _dependency_registration(
    call: CallFact,
    calls_by_id: dict[FactId, CallFact],
    role: Role,
    context: PolicyContext,
) -> bool:
    if role not in context.policy.boundaries.dependency_registration_roles:
        return False
    if call.context.argument_name != "dependencies" or call.context.parent_fact_id is None:
        return False
    parent = calls_by_id.get(call.context.parent_fact_id)
    return (
        parent is not None
        and parent.ref.symbol is not None
        and parent.ref.symbol.value
        in {
            "fastapi.APIRouter",
            "fastapi.FastAPI",
            "fastapi.applications.FastAPI",
            "fastapi.routing.APIRouter",
        }
    )


def layer_boundary_rule_definitions() -> tuple[RuleDefinition, ...]:
    requirements = RuleRequirements(frozenset(), AnalysisStage.FACTS_READY, False, False)
    definitions = (
        (
            ENTRY_RULE_ID,
            "No direct DB or external calls in entrypoints",
            "Routers, Consumers, and Tasks must use Services for DB and external operations.",
            _RoleBoundaryRule(ENTRY_RULE_ID, "entry_roles", "entry"),
            "entry_boundary",
        ),
        (
            SERVICE_RULE_ID,
            "No DB primitives or transport logic in Services",
            "Keep transactions in Services, SQL in Models/Queries, and HTTP logic in Routers.",
            _RoleBoundaryRule(SERVICE_RULE_ID, "service_roles", "service"),
            "service_boundary",
        ),
        (
            QUERY_RULE_ID,
            "Read-only Queries boundary",
            "Do not open sessions, mutate data, or call external systems in Queries.",
            _RoleBoundaryRule(QUERY_RULE_ID, "query_roles", "query"),
            "query_boundary",
        ),
        (
            MODEL_RULE_ID,
            "No external connections in Models",
            "Keep Models focused on persistence, without external APIs or HTTP representation.",
            _RoleBoundaryRule(MODEL_RULE_ID, "model_roles", "model"),
            "model_boundary",
        ),
    )
    role_definitions = tuple(
        RuleDefinition(
            rule_id,
            _role_version(rule_id),
            title,
            help_text,
            RuleTarget.MODULE,
            requirements,
            ChangeImpact.DEPENDENTS
            if rule_id in {ENTRY_RULE_ID, QUERY_RULE_ID}
            else ChangeImpact.SELF,
            implementation,
            (f"tests/fixtures/rules/{fixture}/compliant.py",),
            (f"tests/fixtures/rules/{fixture}/violation.py",),
            applies_to_zones=_ALL_ZONES,
        )
        for rule_id, title, help_text, implementation, fixture in definitions
    )
    dependency = RuleDefinition(
        DEPENDENCY_RULE_ID,
        DEPENDENCY_RULE_VERSION,
        "Depends placement",
        "Use request dependency injection only in entrypoints such as Routers and Consumers.",
        RuleTarget.MODULE,
        requirements,
        ChangeImpact.SELF,
        DependencyInjectionBoundaryRule(),
        ("tests/fixtures/rules/dependency/compliant.py",),
        ("tests/fixtures/rules/dependency/violation.py",),
        applies_to_zones=_ALL_ZONES,
    )
    return (*role_definitions, dependency)
