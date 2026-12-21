from __future__ import annotations

import ast
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from taut.analysis.contracts import TypeTarget
from taut.domain.facts import GuardKind, ResolutionState, SymbolRef
from taut.domain.ids import FactId, SymbolId


@dataclass(frozen=True)
class BindingState:
    candidates: frozenset[SymbolId]
    definite: bool = True
    binding_ids: frozenset[FactId] = frozenset()
    # Store types with their binding so reassignments and branch rollback
    # cannot accidentally retain stale receiver or type-alias information.
    value_type: TypeTarget | None = None
    alias_target: TypeTarget | None = None
    # The stored callable captures the receiver at assignment time. Its
    # method name may differ on each branch, even for the same receiver.
    bound_method: TypeTarget | None = None
    non_null: bool = False


def join_types(options: Sequence[TypeTarget | None]) -> TypeTarget | None:
    """Keep a definite type only if every branch provides the same evidence."""
    first = options[0]
    if all(other == first for other in options[1:]):
        return first
    candidates: set[SymbolId] = set()
    for option in options:
        if isinstance(option, SymbolId):
            candidates.add(option)
        elif option:
            candidates.update(option)
    return tuple(sorted(candidates)) or None


def join_bindings(states: Sequence[BindingState | None]) -> BindingState:
    """Combine the binding evidence observed on multiple execution paths."""
    return BindingState(
        candidates=frozenset(item for state in states if state for item in state.candidates),
        definite=all(state is not None and state.definite for state in states),
        binding_ids=frozenset(item for state in states if state for item in state.binding_ids),
        value_type=join_types([state.value_type if state else None for state in states]),
        alias_target=join_types([state.alias_target if state else None for state in states]),
        bound_method=join_types([state.bound_method if state else None for state in states]),
        non_null=all(state is not None and state.non_null for state in states),
    )


BindingKey = tuple[SymbolId | None, str]
FlowPath = dict[BindingKey, BindingState]
GuardedVisitor = Callable[[Sequence[ast.stmt], GuardKind, bool], object]


class PythonScopeFlow:
    current_scope: SymbolId | None
    binding_states: dict[SymbolId | None, dict[str, BindingState]]
    type_bindings: dict[SymbolId | None, dict[str, BindingState]]
    _branch_baselines: list[dict[BindingKey, BindingState | None]]
    _type_checking_depth: int
    _type_resolution_depth: int

    def _resolve(self, node: ast.AST) -> SymbolRef:
        raise NotImplementedError

    def _declare_assignment(self, name: str) -> None:
        raise NotImplementedError

    def _write_binding(self, scope: SymbolId | None, name: str, state: BindingState) -> None:
        # The first write owns the undo record. A nested path's merged values
        # pass through this same hook so its parent sees exactly those writes.
        bindings = self.binding_states[scope]
        if self._branch_baselines:
            self._branch_baselines[-1].setdefault((scope, name), bindings.get(name))
        elif scope in self.type_bindings:
            self.type_bindings[scope].pop(name, None)
        bindings[name] = state

    def _begin_path(self) -> None:
        self._branch_baselines.append({})

    def _finish_path(self) -> FlowPath:
        """Capture modified bindings and restore the input for the next sibling."""
        path: FlowPath = {}
        for (scope, name), before in self._branch_baselines.pop().items():
            bindings = self.binding_states[scope]
            path[scope, name] = bindings[name]
            if before is None:
                del bindings[name]
            else:
                bindings[name] = before
        return path

    def _merge_flows(self, paths: Sequence[FlowPath]) -> None:
        # A missing key means the branch inherited its input. An absent
        # input makes a name conditional if only some paths define it.
        changed = {key for path in paths for key in path}
        for scope, name in changed:
            before = self.binding_states[scope].get(name)
            states = [path.get((scope, name), before) for path in paths]
            self._write_binding(scope, name, join_bindings(states))

    def _enter_type_checking(self) -> None:
        self._type_checking_depth += 1

    def _leave_type_checking(self) -> None:
        self._type_checking_depth -= 1

    def _enter_type_resolution(self) -> None:
        self._type_resolution_depth += 1

    def _leave_type_resolution(self) -> None:
        self._type_resolution_depth -= 1

    def _branch_result(
        self,
        statements: Sequence[ast.stmt],
        guarded: GuardedVisitor,
        guard: GuardKind = GuardKind.CONDITIONAL,
        type_checking: bool = False,
    ) -> FlowPath:
        self._begin_path()
        guarded(statements, guard, type_checking)
        return self._finish_path()

    def _visit_if_flow(
        self, node: ast.If, visit: Callable[[ast.AST], object], guarded: GuardedVisitor
    ) -> None:
        visit(node.test)
        test_ref = self._resolve(node.test)
        type_checking = test_ref.state is ResolutionState.RESOLVED and test_ref.symbol == SymbolId(
            "typing.TYPE_CHECKING"
        )
        body = self._branch_result(
            node.body,
            guarded,
            GuardKind.TYPE_CHECKING_ONLY if type_checking else GuardKind.CONDITIONAL,
            type_checking,
        )
        alternative = self._branch_result(node.orelse, guarded) if node.orelse else {}
        self._merge_flows([alternative] if type_checking else [body, alternative])
        if type_checking:
            # Publish the type-only branch after restoring the runtime path.
            # Preserve its conditional bindings, including nested alias joins.
            for (scope, name), state in body.items():
                self.type_bindings[scope][name] = state

    def _visit_loop_flow(
        self,
        node: ast.For | ast.AsyncFor | ast.While,
        visit: Callable[[ast.AST], object],
        guarded: GuardedVisitor,
    ) -> None:
        visit(node.iter if isinstance(node, (ast.For, ast.AsyncFor)) else node.test)
        self._begin_path()
        if isinstance(node, (ast.For, ast.AsyncFor)):
            visit(node.target)
        guarded(node.body, GuardKind.CONDITIONAL, False)
        body = self._finish_path()
        zero = self._branch_result(node.orelse, guarded) if node.orelse else {}
        if node.orelse:
            break_path = body
            self._begin_path()
            for (scope, name), state in body.items():
                self._write_binding(scope, name, state)
            guarded(node.orelse, GuardKind.CONDITIONAL, False)
            body = self._finish_path()
            self._merge_flows([body, zero, break_path])
        else:
            self._merge_flows([body, zero])

    def _visit_try_flow(
        self,
        node: ast.Try | ast.TryStar,
        visit: Callable[[ast.AST], object],
        guarded: GuardedVisitor,
    ) -> None:
        self._begin_path()
        for statement in (*node.body, *node.orelse):
            visit(statement)
        paths = [self._finish_path()]
        for handler in node.handlers:
            self._begin_path()
            if handler.type is not None:
                visit(handler.type)
            if handler.name:
                self._declare_assignment(handler.name)
                record_exception = getattr(self, "_record_exception_binding", None)
                if record_exception is not None:
                    record_exception(handler)
            guarded(handler.body, GuardKind.CONDITIONAL, False)
            paths.append(self._finish_path())
        self._merge_flows(paths)
        for statement in node.finalbody:
            visit(statement)

    def _visit_match_flow(
        self, node: ast.Match, visit: Callable[[ast.AST], object], guarded: GuardedVisitor
    ) -> None:
        visit(node.subject)
        paths: list[FlowPath] = []
        exhaustive = False
        for case in node.cases:
            self._begin_path()
            for child in ast.walk(case.pattern):
                if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
                    self._declare_assignment(child.name)
                elif isinstance(child, ast.MatchMapping) and child.rest:
                    self._declare_assignment(child.rest)
            visit(case.pattern)
            if case.guard is not None:
                visit(case.guard)
            guarded(case.body, GuardKind.CONDITIONAL, False)
            paths.append(self._finish_path())
            exhaustive = exhaustive or (
                isinstance(case.pattern, ast.MatchAs)
                and case.pattern.pattern is None
                and case.guard is None
            )
        if not exhaustive:
            paths.append({})
        self._merge_flows(paths)
