from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import replace
from functools import cached_property

from taut.analysis.contracts import ReceiverPath
from taut.analysis.python.context_managers import yielded_annotation
from taut.analysis.python.receiver_flow import is_generator
from taut.analysis.python.symbol_resolver import PythonSymbolResolver
from taut.analysis.python.syntax_context import SyntaxContextStack
from taut.analysis.python.type_annotations import ValueShape
from taut.domain.facts import GuardKind, SymbolRef, SyntaxPosition
from taut.domain.ids import FactId, SymbolId
from taut.domain.relations import BindingKind


class PythonControlFlowVisitor(PythonSymbolResolver, ast.NodeVisitor):
    _syntax: SyntaxContextStack
    enclosing_contexts: list[SymbolRef]
    _binding_targets: dict[ast.AST, BindingKind]

    def _mark_target(self, target: ast.AST, kind: BindingKind) -> None:
        if isinstance(target, ast.Name):
            self._binding_targets[target] = kind
        elif isinstance(target, (ast.List, ast.Tuple)):
            for element in target.elts:
                self._mark_target(element, kind)
        elif isinstance(target, ast.Starred):
            self._mark_target(target.value, kind)

    def _iteration_type(self, target: ast.expr, iterable: ast.expr) -> None:
        collection = self._shape_of(iterable)
        if collection and collection.iteration:
            item = collection.iteration
            if isinstance(target, ast.Name):
                self._assignment_types[target] = item.target, None
                self._values.loop_shapes[target] = item
            elif isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == len(
                item.positions
            ):
                for name, value in zip(target.elts, item.positions, strict=True):
                    if isinstance(name, ast.Name):
                        self._assignment_types[name] = value.target, None
                        self._values.loop_shapes[name] = value

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._mark_target(node.target, BindingKind.WALRUS)
        self.generic_visit(node)

    def _visit_lambda_scope(self, node: ast.Lambda) -> None:
        for default in (*node.args.defaults, *(item for item in node.args.kw_defaults if item)):
            self.visit(default)
        previous = self.current_scope
        self.current_scope = self.node_scopes[node]
        arguments = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
        if node.args.vararg is not None:
            arguments += (node.args.vararg,)
        if node.args.kwarg is not None:
            arguments += (node.args.kwarg,)
        for argument in arguments:
            self._declare(argument.arg, self._child_symbol(self.current_scope, argument.arg))
        self.visit(node.body)
        self.current_scope = previous

    def _apply_filter(self, test: ast.expr) -> None:
        raise NotImplementedError

    def _visit_comprehension_scope(
        self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
    ) -> None:
        first, *rest = node.generators
        self.visit(first.iter)
        self._iteration_type(first.target, first.iter)
        previous = self.current_scope
        self.current_scope = self.node_scopes[node]
        self._mark_target(first.target, BindingKind.COMPREHENSION)
        self.visit(first.target)
        for condition in first.ifs:
            self.visit(condition)
            self._apply_filter(condition)
        for generator in rest:
            self.visit(generator.iter)
            self._iteration_type(generator.target, generator.iter)
            self._mark_target(generator.target, BindingKind.COMPREHENSION)
            self.visit(generator.target)
            for condition in generator.ifs:
                self.visit(condition)
                self._apply_filter(condition)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.current_scope = previous

    def _visit_guarded_statements(
        self, statements: Sequence[ast.stmt], guard: GuardKind, type_checking: bool
    ) -> None:
        if type_checking:
            self._enter_type_checking()
        with self._syntax.occurrence(guard=guard):
            for statement in statements:
                self.visit(statement)
        if type_checking:
            self._leave_type_checking()

    def visit_If(self, node: ast.If) -> None:
        self._visit_if_flow(node, self.visit, self._visit_guarded_statements)

    def visit_For(self, node: ast.For) -> None:
        self._iteration_type(node.target, node.iter)
        self._mark_target(node.target, BindingKind.LOOP)
        self._visit_loop_flow(node, self.visit, self._visit_guarded_statements)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._iteration_type(node.target, node.iter)
        self._mark_target(node.target, BindingKind.LOOP)
        self._visit_loop_flow(node, self.visit, self._visit_guarded_statements)

    def visit_While(self, node: ast.While) -> None:
        self._visit_loop_flow(node, self.visit, self._visit_guarded_statements)

    def visit_Try(self, node: ast.Try) -> None:
        self._visit_try_flow(node, self.visit, self._visit_guarded_statements)

    def visit_TryStar(self, node: ast.TryStar) -> None:
        self._visit_try_flow(node, self.visit, self._visit_guarded_statements)

    def visit_Match(self, node: ast.Match) -> None:
        self._visit_match_flow(node, self.visit, self._visit_guarded_statements)

    @cached_property
    def _local_contexts(self) -> dict[tuple[FactId, bool], tuple[SymbolId, ValueShape]]:
        return {}

    def _register_context_manager(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef, symbol: SymbolId
    ) -> None:
        """Distinguish a returned manager from a generator's yielded item."""
        if self._branch_baselines:
            return
        if not node.decorator_list and isinstance(node, ast.FunctionDef) and node.returns:
            self._annotation_type(node.returns)
            contract = self._values.annotations.get(node.returns)
            if contract and contract.manager and not is_generator(node):
                mode, item = contract.manager
                self._remember_manager(node.name, symbol, mode, item)
            return
        if len(node.decorator_list) != 1:
            return
        decorator = self._resolve(node.decorator_list[0]).symbol
        if decorator is None:
            return
        annotation = yielded_annotation(node, decorator, self._annotation_symbol)
        if annotation is not None:
            target = self._annotation_type(annotation)
            shape = self._values.annotations.get(annotation, ValueShape(target))
            self._remember_manager(node.name, symbol, isinstance(node, ast.AsyncFunctionDef), shape)

    def _remember_manager(
        self, name: str, symbol: SymbolId, asynchronous: bool, shape: ValueShape
    ) -> None:
        binding = self._lookup_binding_state(name)
        if binding is not None and binding.definite and binding.alias_target == symbol:
            for key in binding.binding_ids:
                self._local_contexts[key, asynchronous] = symbol, shape

    def _receiver_path(self, node: ast.expr, depth: int = 0) -> ReceiverPath | None:
        raise NotImplementedError

    def _entered_value(
        self, expression: ast.expr, asynchronous: bool
    ) -> ValueShape | ReceiverPath | None:
        if not isinstance(expression, ast.Call):
            return None
        configured = self._context_provider(expression, asynchronous)
        if configured:
            if not configured.fallback:
                return ValueShape(configured.item_type)
            # A configured lifetime is not evidence for a particular driver.
            # Retain the legacy async default only for an untyped provider.
            return ReceiverPath(
                configured.symbol,
                awaited=False,
                entered=((0, asynchronous),),
                fallback_item=configured.item_type if asynchronous else None,
            )
        return self._unconfigured_context(expression, asynchronous)

    def _unconfigured_context(
        self, expression: ast.Call, asynchronous: bool
    ) -> ValueShape | ReceiverPath | None:
        callee = expression.func
        keys = self._resolved_binding_ids(callee)
        if len(keys) == 1 and self._resolve(callee).symbol is not None:
            local = self._local_contexts.get((keys[0], asynchronous))
            if local is not None:
                return local[1]
        shape = self._shape_of(callee)
        if shape and shape.factory:
            mode, item = shape.factory
            return item if mode == asynchronous else None
        if isinstance(callee, ast.Name) and (alias := self._value_type(callee)):
            # A parameter annotated with an imported callable type alias
            # depends on the alias declaration, not the parameter symbol.
            return ReceiverPath(alias, entered=((0, asynchronous),))
        if isinstance(callee, ast.Name) and (choices := self._resolve(callee).candidates):
            # A conditional import can supply a real manager on only one path.
            return ReceiverPath(choices, awaited=False, entered=((0, asynchronous),))
        return self._entered_path(expression, asynchronous)

    def _entered_path(self, expression: ast.Call, asynchronous: bool) -> ReceiverPath | None:
        path = self._receiver_path(expression)
        if path is None:
            return None
        entry = (len(path.steps), asynchronous)
        defaults = path.default_entries
        if self._values.overrides.eligible(expression, self._resolved_binding_ids):
            defaults = (*defaults, len(path.steps))
        return replace(path, entered=(*path.entered, entry), default_entries=defaults)

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> None:
        pushed_contexts = 0
        for item in node.items:
            with self._syntax.occurrence(position=SyntaxPosition.CONTEXT_MANAGER):
                self.visit(item.context_expr)
            if isinstance(item.context_expr, ast.Call):
                self.enclosing_contexts.append(self._resolve(item.context_expr.func))
                pushed_contexts += 1
            if item.optional_vars is None:
                continue
            value = None
            if isinstance(item.optional_vars, ast.Name):
                value = self._entered_value(item.context_expr, isinstance(node, ast.AsyncWith))
                if isinstance(value, ValueShape):
                    self._assignment_types[item.optional_vars] = value.target, None
                    self._values.loop_shapes[item.optional_vars] = value
            self._mark_target(item.optional_vars, BindingKind.WITH_ITEM)
            self.visit(item.optional_vars)
            if isinstance(value, ReceiverPath):
                for key in self._resolved_binding_ids(item.optional_vars):
                    self._values.paths[key] = value
        for statement in node.body:
            self.visit(statement)
        if pushed_contexts:
            del self.enclosing_contexts[-pushed_contexts:]

    def visit_With(self, node: ast.With) -> None:
        self._visit_with(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._visit_with(node)
