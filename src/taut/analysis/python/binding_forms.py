# pyright: reportPrivateUsage=false
from __future__ import annotations

import ast
from dataclasses import replace
from typing import Any, Protocol

from taut.analysis.contracts import SourceInput, TypeTarget
from taut.analysis.python.expression_summary import ExpressionSummarizer
from taut.analysis.python.receiver_flow import ReceiverFlow
from taut.analysis.python.scope_flow import join_types
from taut.analysis.python.type_annotations import TYPE_ALIAS
from taut.domain.facts import (
    BindingFact,
    ExpressionSummary,
    FactKind,
    FieldFact,
    FunctionFact,
    ReferenceFact,
    ScopeKind,
    SymbolRef,
    SyntaxContext,
)
from taut.domain.ids import FactId, SymbolId
from taut.domain.location import SourceRange
from taut.domain.provenance import Provenance
from taut.domain.relations import BindingKind


class _BindingHost(Protocol):
    source: SourceInput
    current_scope: SymbolId | None
    node_scopes: dict[ast.AST, SymbolId]
    _binding_targets: dict[ast.AST, BindingKind]
    binding_facts: list[BindingFact]
    references: list[ReferenceFact]
    fields: list[FieldFact]
    functions: list[FunctionFact]
    function_symbols: set[SymbolId]
    class_symbols: set[SymbolId]
    _assignment_types: dict[ast.Name, tuple[TypeTarget | None, TypeTarget | None]]
    _assignment_methods: dict[ast.Name, TypeTarget]
    _typed_members: dict[ast.AST, TypeTarget]
    _values: ReceiverFlow
    _reference_binding_ids: dict[FactId, FactId | None]
    _reference_candidate_binding_ids: dict[FactId, tuple[FactId, ...]]

    def _expression_summary(self, node: ast.AST) -> ExpressionSummary: ...
    def _add_field(
        self,
        name: str,
        node: ast.AST,
        annotation: ExpressionSummary | None,
        value: ExpressionSummary | None,
        is_annotated: bool,
    ) -> None: ...

    def _declare_assignment(
        self,
        name: str,
        binding_id: FactId | None = None,
        value_type: TypeTarget | None = None,
        alias_target: TypeTarget | None = None,
        bound_method: TypeTarget | None = None,
    ) -> None: ...
    def _record_member(self, node: ast.AST, fact_id: FactId) -> None: ...
    def _value_type(self, node: ast.AST) -> TypeTarget | None: ...
    def _literal_member(self, node: ast.Call) -> TypeTarget | None: ...
    def _implicit_alias(self, node: ast.expr) -> TypeTarget | None: ...
    def _declare(self, name: str, symbol: SymbolId, binding_id: FactId | None = None) -> None: ...
    def _resolved_binding_ids(self, node: ast.AST) -> tuple[FactId, ...]: ...
    def _binding_scope(self, name: str) -> SymbolId | None: ...
    def _child_symbol(self, scope: SymbolId | None, name: str) -> SymbolId: ...
    def _next_fact_id(self, kind: FactKind, subject: str) -> FactId: ...
    def _location(self, node: ast.AST) -> SourceRange: ...
    def _provenance(self, node: ast.AST) -> Provenance: ...
    def _syntax_context(self) -> SyntaxContext: ...
    def _resolve(self, node: ast.AST) -> SymbolRef: ...
    def _unpack_values(self, target: ast.expr, value: ast.expr) -> None: ...
    def _remember_alias(self, target: ast.Name, expression: ast.expr) -> None: ...
    def _annotation_type(self, node: ast.expr | None) -> TypeTarget | None: ...
    def generic_visit(self, node: ast.AST) -> Any: ...
    def _visit_lambda_scope(self, node: ast.Lambda) -> None: ...
    def _visit_comprehension_scope(
        self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
    ) -> None: ...
    def _record_binding(self, name: str, node: ast.AST, kind: BindingKind) -> None: ...
    def visit(self, node: ast.AST) -> Any: ...


def _stored_method(host: _BindingHost, value: ast.expr) -> TypeTarget | None:
    if isinstance(value, ast.Call):
        return host._literal_member(value)
    if isinstance(value, ast.IfExp):
        return join_types([_stored_method(host, value.body), _stored_method(host, value.orelse)])
    if isinstance(value, (ast.Name, ast.Attribute)):
        ref = host._resolve(value)
        if value in host._typed_members:
            return ref.symbol or ref.candidates or None
    return None


def _unpack_methods(host: _BindingHost, target: ast.expr, value: ast.expr) -> None:
    if isinstance(target, ast.Name):
        if (method := _stored_method(host, value)) is not None:
            host._assignment_methods[target] = method
    elif (
        isinstance(target, (ast.List, ast.Tuple))
        and isinstance(value, (ast.List, ast.Tuple))
        and len(target.elts) == len(value.elts)
        and not any(isinstance(item, ast.Starred) for item in (*target.elts, *value.elts))
    ):
        for child, expression in zip(target.elts, value.elts, strict=True):
            _unpack_methods(host, child, expression)


class PythonBindingFormsMixin:
    def visit_AnnAssign(self: _BindingHost, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name):
            annotation = self._annotation_type(node.annotation)
            if isinstance(annotation, SymbolId) and annotation.value in TYPE_ALIAS:
                self._assignment_types[node.target] = None, self._annotation_type(node.value)
            else:
                if annotation is not None:
                    self._assignment_types[node.target] = annotation, None
                if node.value is not None:
                    _unpack_methods(self, node.target, node.value)
            self._add_field(
                node.target.id,
                node,
                self._expression_summary(node.annotation),
                self._expression_summary(node.value) if node.value is not None else None,
                True,
            )
        self.generic_visit(node)
        if (
            isinstance(node.target, ast.Name)
            and node.value is not None
            and isinstance((target := self._annotation_type(node.annotation)), SymbolId)
            and target.value in TYPE_ALIAS
        ):
            self._remember_alias(node.target, node.value)

    def visit_Assign(self: _BindingHost, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._add_field(target.id, node, None, self._expression_summary(node.value), False)
        self.visit(node.value)
        inferred = self._value_type(node.value)
        # A stored method can also have a broad annotation such as Callable.
        # Copy the captured member through name aliases independently of it.
        if inferred is None or isinstance(node.value, (ast.Name, ast.List, ast.Tuple)):
            for target in node.targets:
                _unpack_methods(self, target, node.value)
        alias = (
            self._implicit_alias(node.value)
            if inferred is None and node.value not in self._typed_members
            else None
        )
        for target in node.targets:
            if isinstance(target, (ast.List, ast.Tuple)):
                self._unpack_values(target, node.value)
            if isinstance(target, ast.Name) and (inferred is not None or alias is not None):
                self._assignment_types[target] = inferred, alias
            self.visit(target)
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Lambda):
                self._declare(target.id, self.node_scopes[node.value])

    def visit_TypeAlias(self: _BindingHost, node: ast.TypeAlias) -> None:
        if not node.type_params:
            self._assignment_types[node.name] = None, self._annotation_type(node.value)
        self.generic_visit(node)
        if not node.type_params:
            self._remember_alias(node.name, node.value)

    def _add_field(
        self: _BindingHost,
        name: str,
        node: ast.AST,
        annotation: ExpressionSummary | None,
        value: ExpressionSummary | None,
        is_annotated: bool,
    ) -> None:
        if self.current_scope is not None and self.current_scope not in self.class_symbols:
            return
        symbol = self._child_symbol(self.current_scope, name)
        self.fields.append(
            FieldFact(
                id=self._next_fact_id(FactKind.FIELD, symbol.value),
                module_id=self.source.module_id,
                owner_symbol=self.current_scope,
                symbol_id=symbol,
                name=name,
                annotation=annotation,
                value=value,
                is_annotated=is_annotated,
                location=self._location(node),
                provenance=self._provenance(node),
                context=self._syntax_context(),
            )
        )

    def _record_binding(self: _BindingHost, name: str, node: ast.AST, kind: BindingKind) -> None:
        binding_id = self._next_fact_id(FactKind.FIELD, f"binding:{kind}:{name}")
        self._declare_assignment(name, binding_id)
        scope = self._binding_scope(name)
        symbol = self._child_symbol(scope, name)
        self.binding_facts.append(
            BindingFact(
                id=binding_id,
                module_id=self.source.module_id,
                local_name=name,
                kind=kind,
                lexical_owner=scope,
                symbol_id=symbol,
                location=self._location(node),
                provenance=self._provenance(node),
                context=replace(self._syntax_context(), lexical_owner=scope),
            )
        )

    def _record_exception_binding(self: _BindingHost, node: ast.ExceptHandler) -> None:
        if node.name:
            self._record_binding(node.name, node, BindingKind.EXCEPTION)

    def visit_Name(self: _BindingHost, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            ref = self._resolve(node)
            reference_id = self._next_fact_id(
                FactKind.REFERENCE, ref.symbol.value if ref.symbol else ref.written_name
            )
            self.references.append(
                ReferenceFact(
                    id=reference_id,
                    module_id=self.source.module_id,
                    ref=ref,
                    enclosing_symbol=self.current_scope,
                    location=self._location(node),
                    provenance=self._provenance(node),
                    context=self._syntax_context(),
                )
            )
            candidate_binding_ids = self._resolved_binding_ids(node)
            self._reference_binding_ids[reference_id] = (
                candidate_binding_ids[0] if len(candidate_binding_ids) == 1 else None
            )
            self._reference_candidate_binding_ids[reference_id] = candidate_binding_ids
            if node in self._typed_members or (
                len(candidate_binding_ids) == 1 and candidate_binding_ids[0] in self._values.paths
            ):
                self._record_member(node, reference_id)
        elif isinstance(node.ctx, (ast.Store, ast.Del)):
            kind = self._binding_targets.get(node, BindingKind.ASSIGNMENT)
            binding_id = self._next_fact_id(FactKind.FIELD, f"binding:{kind}:{node.id}")
            value_type, alias = self._assignment_types.get(node, (None, None))
            self._declare_assignment(
                node.id, binding_id, value_type, alias, self._assignment_methods.get(node)
            )
            scope = self._binding_scope(node.id)
            symbol = self._child_symbol(scope, node.id)
            self.binding_facts.append(
                BindingFact(
                    id=binding_id,
                    module_id=self.source.module_id,
                    local_name=node.id,
                    kind=kind,
                    lexical_owner=scope,
                    symbol_id=symbol,
                    location=self._location(node),
                    provenance=self._provenance(node),
                    context=replace(self._syntax_context(), lexical_owner=scope),
                )
            )

    def visit_Lambda(self: _BindingHost, node: ast.Lambda) -> None:
        scope = self.node_scopes[node]
        self.functions.append(
            FunctionFact(
                id=self._next_fact_id(FactKind.FUNCTION, scope.value),
                module_id=self.source.module_id,
                symbol_id=scope,
                name="<lambda>",
                is_async=False,
                decorators=(),
                parameters=ExpressionSummarizer(self._resolve).parameters(node),
                return_annotation=None,
                has_docstring=False,
                location=self._location(node),
                provenance=self._provenance(node),
                context=self._syntax_context(),
            )
        )
        self.function_symbols.add(scope)
        arguments = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
        if node.args.vararg is not None:
            arguments += (node.args.vararg,)
        if node.args.kwarg is not None:
            arguments += (node.args.kwarg,)
        for argument in arguments:
            symbol = self._child_symbol(scope, argument.arg)
            self.binding_facts.append(
                BindingFact(
                    id=self._next_fact_id(
                        FactKind.FIELD, f"parameter:{scope.value}:{argument.arg}"
                    ),
                    module_id=self.source.module_id,
                    local_name=argument.arg,
                    kind=BindingKind.PARAMETER,
                    lexical_owner=scope,
                    symbol_id=symbol,
                    location=self._location(argument),
                    provenance=self._provenance(argument),
                    context=replace(
                        self._syntax_context(), lexical_owner=scope, scope_kind=ScopeKind.FUNCTION
                    ),
                )
            )
        self._visit_lambda_scope(node)

    def _visit_comprehension(
        self: _BindingHost,
        node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
    ) -> None:
        self._visit_comprehension_scope(node)

    visit_ListComp = _visit_comprehension
    visit_SetComp = _visit_comprehension
    visit_DictComp = _visit_comprehension
    visit_GeneratorExp = _visit_comprehension

    def visit_MatchAs(self: _BindingHost, node: ast.MatchAs) -> None:
        if node.name:
            self._record_binding(node.name, node, BindingKind.PATTERN)
        if node.pattern is not None:
            self.visit(node.pattern)

    def visit_MatchStar(self: _BindingHost, node: ast.MatchStar) -> None:
        if node.name:
            self._record_binding(node.name, node, BindingKind.PATTERN)

    def visit_MatchMapping(self: _BindingHost, node: ast.MatchMapping) -> None:
        if node.rest:
            self._record_binding(node.rest, node, BindingKind.PATTERN)
        for key in node.keys:
            self.visit(key)
        for pattern in node.patterns:
            self.visit(pattern)
