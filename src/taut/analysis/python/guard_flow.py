"""Use runtime guard evidence only on paths dominated by that guard."""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import cached_property

from taut.analysis.contracts import TypeTarget
from taut.analysis.python.control_flow import PythonControlFlowVisitor
from taut.analysis.python.scope_flow import BindingState, FlowPath, join_types
from taut.domain.facts import GuardKind
from taut.domain.ids import SymbolId

# These classes have a known member surface. User classes can implement
# arbitrary instance checks and cannot be trusted just because of their names.
_CLASSES = frozenset(
    {
        "datetime.date",
        "datetime.datetime",
        "datetime.time",
        "datetime.timedelta",
        "builtins.str",
        "builtins.bytes",
        "builtins.list",
        "builtins.tuple",
        "builtins.dict",
        "builtins.set",
        "builtins.frozenset",
    }
)


@dataclass(frozen=True)
class Branch:
    name: str
    positive: bool
    narrowed: BindingState
    alternative: BindingState


def _simple_name(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Name) or (
        isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name)
    )


def _compatible(previous: TypeTarget | None, target: SymbolId) -> bool:
    if previous is None:
        return True
    options = (previous,) if isinstance(previous, SymbolId) else previous
    if previous == target:
        return False
    return any(
        option == target
        or option.value in {"builtins.object", "typing.Any", "typing_extensions.Any"}
        or (target.value == "datetime.datetime" and option.value == "datetime.date")
        for option in options
    )


class PythonGuardFlowVisitor(PythonControlFlowVisitor):
    def _guard(self, test: ast.expr) -> tuple[str, bool, bool] | None:
        """Return name, non-null branch and whether the other branch proves None."""
        if isinstance(test, ast.Name):
            return test.id, True, False
        if (
            isinstance(test, ast.UnaryOp)
            and isinstance(test.op, ast.Not)
            and isinstance(test.operand, ast.Name)
        ):
            return test.operand.id, False, False
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], (ast.Is, ast.IsNot))
        ):
            value, other = test.left, test.comparators[0]
            if isinstance(value, ast.Constant):
                value, other = other, value
            if (
                isinstance(value, ast.Name)
                and isinstance(other, ast.Constant)
                and other.value is None
            ):
                return value.id, isinstance(test.ops[0], ast.IsNot), True
        return None

    def _narrow(self, name: str) -> tuple[BindingState, BindingState] | None:
        state = self.binding_states[self._binding_scope(name)].get(name)
        shape = self._values.shape(state)
        if state is None or not state.definite:
            return None
        if shape and shape.non_null:
            return state, replace(state, value_type=shape.non_null.target, non_null=True)
        # A function imported from another module is linked only after
        # extraction. Retain the guard without manufacturing a return type.
        if len(state.binding_ids) == 1 and next(iter(state.binding_ids)) in self._values.paths:
            return state, replace(state, non_null=True)
        return None

    def visit_Assert(self, node: ast.Assert) -> None:
        self.generic_visit(node)
        self._apply_filter(node.test)

    def _apply_filter(self, test: ast.expr) -> None:
        guard = self._guard(test)
        if guard and guard[1] and (pair := self._narrow(guard[0])):
            self._write_binding(self._binding_scope(guard[0]), guard[0], pair[1])

    def _instance_guard(self, test: ast.expr) -> Branch | None:
        positive = not (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not))
        if not positive and isinstance(test, ast.UnaryOp):
            test = test.operand
        if not isinstance(test, ast.Call) or test.keywords or len(test.args) != 2:
            return None
        subject, cls = test.args
        if (
            not isinstance(subject, ast.Name)
            or not _simple_name(cls)
            or not _simple_name(test.func)
        ):
            return None
        if self._wildcard_import or self._resolve(test.func).symbol != SymbolId(
            "builtins.isinstance"
        ):
            return None
        target = self._resolve(cls).symbol
        if not target or target.value not in _CLASSES:
            return None
        return self._instance_branch(subject.id, positive, target)

    def _instance_branch(self, name: str, positive: bool, target: SymbolId) -> Branch | None:
        scope = self.current_scope
        if self.scopes[scope].kind != "function" or self._binding_scope(name) != scope:
            return None
        state = self.binding_states[scope].get(name)
        if not state or not state.definite or state.bound_method or state.alias_target:
            return None
        if not _compatible(state.value_type, target):
            return None
        return Branch(name, positive, replace(state, value_type=target), state)

    @cached_property
    def _conditional_safety(self) -> dict[ast.IfExp, bool]:
        return {}

    def _safe_expression(self, node: ast.IfExp) -> bool:
        if node not in self._conditional_safety:
            self._conditional_safety[node] = not any(
                isinstance(n, (ast.NamedExpr, ast.Lambda, ast.comprehension))
                for n in ast.walk(node)
            )
        return self._conditional_safety[node]

    def _conditional[T](self, node: ast.IfExp, inspect: Callable[[ast.expr], T]) -> tuple[T, T]:
        branch = self._instance_guard(node.test)
        if not branch or not self._safe_expression(node):
            return inspect(node.body), inspect(node.orelse)

        # Summaries and return-type queries may run before the visitor. Each
        # must resolve the same attributes under the same branch-local evidence.
        def evaluate(expr: ast.expr, positive: bool) -> T:
            if positive != branch.positive:
                return inspect(expr)
            self._begin_path()
            try:
                self._write_binding(self.current_scope, branch.name, branch.narrowed)
                return inspect(expr)
            finally:
                self._finish_path()

        return evaluate(node.body, True), evaluate(node.orelse, False)

    def _branch_symbols(
        self, node: ast.IfExp, symbols: Callable[[ast.AST], tuple[SymbolId, ...]]
    ) -> tuple[SymbolId, ...]:
        result = set(symbols(node.test))
        for arm in self._conditional(node, symbols):
            result.update(arm)
        return tuple(sorted(result))

    def _value_type(self, node: ast.AST) -> TypeTarget | None:
        if isinstance(node, ast.IfExp):
            return join_types(self._conditional(node, self._value_type))
        return super()._value_type(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        with self._syntax.occurrence(guard=GuardKind.CONDITIONAL):
            self._conditional(node, self.visit)

    def _statement_guard(self, test: ast.expr) -> Branch | None:
        guard = self._guard(test)
        if not guard:
            return self._instance_guard(test)
        name, positive, exact = guard
        pair = self._narrow(name)
        if not pair:
            return None
        previous, narrowed = pair
        negative = replace(previous, value_type=None) if exact else previous
        return Branch(name, positive, narrowed, negative)

    def visit_If(self, node: ast.If) -> None:
        branch = self._statement_guard(node.test)
        if branch is None:
            super().visit_If(node)
            return
        self.visit(node.test)
        paths: list[FlowPath] = []
        key = self._binding_scope(branch.name), branch.name
        for statements, keep in ((node.body, branch.positive), (node.orelse, not branch.positive)):
            self._begin_path()
            self._write_binding(*key, branch.narrowed if keep else branch.alternative)
            self._visit_guarded_statements(statements, GuardKind.CONDITIONAL, False)
            path = self._finish_path()
            if not statements or not isinstance(statements[-1], (ast.Raise, ast.Return)):
                paths.append(path)
        if len(paths) == 2 and all(
            path.get(key) in (branch.narrowed, branch.alternative) for path in paths
        ):
            # A test alone is not an assignment. Both surviving arms preserve the initial binding.
            for path in paths:
                path.pop(key, None)
        if paths:
            self._merge_flows(paths)
