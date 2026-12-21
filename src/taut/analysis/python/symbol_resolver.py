from __future__ import annotations

import ast
from collections import defaultdict
from collections.abc import Sequence

from taut.analysis.contracts import ContextManagerProvider, ModuleTypeLinks, SourceInput, TypeTarget
from taut.analysis.module_identity import absolute_import_base
from taut.analysis.python.closure_flow import ClosureFlow
from taut.analysis.python.fact_ids import next_fact_id
from taut.analysis.python.identity import PYTHON_AST_IDENTITY
from taut.analysis.python.known_types import BUILTIN_CALLABLES, context_item_type
from taut.analysis.python.member_links import method_reference, module_type_links
from taut.analysis.python.receiver_flow import ReceiverFlow
from taut.analysis.python.resolver_primitives import Scope, node_range, written_name
from taut.analysis.python.scope_flow import BindingState, PythonScopeFlow
from taut.analysis.python.scope_names import collect_scope_names
from taut.analysis.python.type_annotations import annotation_type
from taut.analysis.python.value_types import PythonValueTypesMixin
from taut.domain.facts import FactKind, ResolutionState, SymbolRef
from taut.domain.ids import FactId, SymbolId
from taut.domain.location import SourceRange
from taut.domain.provenance import Provenance


class PythonSymbolResolver(PythonValueTypesMixin, PythonScopeFlow):
    occurrences: dict[tuple[str, str, str], int]

    def __init__(self, source: SourceInput) -> None:
        self.source = source
        self._symbols: dict[str, SymbolId] = {}
        self._wildcard_import = False
        self.current_scope: SymbolId | None = None
        self.scopes: dict[SymbolId | None, Scope] = {None: Scope(None, None, "module")}
        self.binding_states: dict[SymbolId | None, dict[str, BindingState]] = defaultdict(dict)
        self._branch_baselines = []
        self.type_bindings: dict[SymbolId | None, dict[str, BindingState]] = defaultdict(dict)
        self.future_bindings: dict[SymbolId | None, dict[str, SymbolId]] = defaultdict(dict)
        self.class_symbols: set[SymbolId] = set()
        self._values = ReceiverFlow()
        self._closures = ClosureFlow()
        self._assignment_types: dict[ast.Name, tuple[TypeTarget | None, TypeTarget | None]] = {}
        self._assignment_methods: dict[ast.Name, TypeTarget] = {}
        self._annotation_types: dict[ast.expr, TypeTarget | None] = {}
        self._typed_members: dict[ast.AST, TypeTarget] = {}
        self._member_owners: list[tuple[FactId, TypeTarget]] = []
        self._type_exports: tuple[tuple[SymbolId, TypeTarget], ...] = ()
        self.local_names: dict[SymbolId, set[str]] = defaultdict(set)
        self.global_names: dict[SymbolId, set[str]] = defaultdict(set)
        self.nonlocal_names: dict[SymbolId, set[str]] = defaultdict(set)
        self._type_checking_depth = 0
        self._type_resolution_depth = 0
        self._locations: dict[ast.AST, SourceRange] = {}
        self._location_values: dict[SourceRange, SourceRange] = {}
        self._provenance_values: dict[SourceRange, Provenance] = {}
        self._provenances: dict[ast.AST, Provenance] = {}
        self._written_names: dict[ast.AST, str] = {}
        self._resolutions: dict[ast.AST, SymbolRef] = {}
        self.node_scopes: dict[ast.AST, SymbolId] = {}
        self.variable_symbols: set[SymbolId] = set()
        self.function_returns: dict[
            ast.FunctionDef | ast.AsyncFunctionDef, list[ast.expr | None]
        ] = {}
        self.context_manager_providers: dict[SymbolId, ContextManagerProvider] = {}

    def _symbol(self, value: str) -> SymbolId:
        symbol = self._symbols.get(value)
        if symbol is None:
            symbol = SymbolId(value)
            self._symbols[value] = symbol
        return symbol

    def _prime_statements(self, statements: list[ast.stmt], scope: SymbolId | None) -> None:
        """Plan lexical scopes without making executable bindings visible early."""
        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._prime_definition(statement, scope)
            elif isinstance(statement, (ast.Import, ast.ImportFrom)):
                if scope is None:
                    self._prime_import(statement)
            else:
                if scope is None:
                    future = statement
                    if isinstance(statement, ast.If) and self._is_type_checking_test(
                        statement.test
                    ):
                        future = ast.If(test=statement.test, body=statement.orelse, orelse=[])
                    for name in collect_scope_names([future]).assigned:
                        self.future_bindings[None][name] = self._child_symbol(None, name)
                self._prime_scope_nodes([statement], scope)

    def _prime_import(self, node: ast.Import | ast.ImportFrom) -> None:
        future = self.future_bindings[None]
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.partition(".")[0]
                future[alias.asname or root] = self._symbol(alias.name if alias.asname else root)
            return
        base = self._absolute_import_base(node.module, node.level)
        for alias in node.names:
            if alias.name == "*":
                self._wildcard_import = True
            else:
                future[alias.asname or alias.name] = self._symbol(
                    f"{base}.{alias.name}" if base else alias.name
                )

    def _prime_definition(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
        scope: SymbolId | None,
    ) -> None:
        symbol = self._child_symbol(scope, node.name)
        self.node_scopes[node] = symbol
        kind = "class" if isinstance(node, ast.ClassDef) else "function"
        self.scopes[symbol] = Scope(symbol, scope, kind)
        if scope is None:
            self.future_bindings[scope][node.name] = symbol
        if isinstance(node, ast.ClassDef):
            self._prime_scope_nodes([*node.decorator_list, *node.bases], scope)
        else:
            args = node.args
            outer: list[ast.AST] = [
                *node.decorator_list,
                *args.defaults,
                *(item for item in args.kw_defaults if item),
                *(
                    arg.annotation
                    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)
                    if arg.annotation is not None
                ),
            ]
            if node.returns is not None:
                outer.append(node.returns)
            self._prime_scope_nodes(outer, scope)
            self._plan_function_names(node, symbol)
            self._bind_parameter_names(args, symbol)
        self._prime_scope_nodes(node.body, symbol)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._closures.plan(node, symbol, self.node_scopes, self.local_names)

    def _bind_parameter_names(self, args: ast.arguments, symbol: SymbolId) -> None:
        names = self.local_names[symbol]
        names.update(arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs))
        if args.vararg is not None:
            names.add(args.vararg.arg)
        if args.kwarg is not None:
            names.add(args.kwarg.arg)

    def _is_type_checking_test(self, node: ast.expr) -> bool:
        if isinstance(node, ast.Name):
            return self.future_bindings[None].get(node.id) == self._symbol("typing.TYPE_CHECKING")
        return (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "typing"
            and node.attr == "TYPE_CHECKING"
        )

    def _plan_function_names(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef, scope: SymbolId
    ) -> None:
        names = collect_scope_names(node.body)
        self.global_names[scope].update(names.globals)
        self.nonlocal_names[scope].update(names.nonlocals)
        self.local_names[scope].update(names.assigned)
        self.local_names[scope].difference_update(names.globals, names.nonlocals)
        self.function_returns[node] = names.returns

    def _prime_scope_nodes(self, nodes: Sequence[ast.AST], scope: SymbolId | None) -> None:
        for node in nodes:
            if scope is None and isinstance(node, ast.ImportFrom) and node.names[0].name == "*":
                self._wildcard_import = True
            if isinstance(node, (ast.Name, ast.Constant)) or not node._fields:
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node not in self.node_scopes:
                    self._prime_statements([node], scope)
                continue
            if isinstance(node, ast.Lambda):
                self._prime_scope_nodes(
                    [*node.args.defaults, *(item for item in node.args.kw_defaults if item)], scope
                )
                symbol = self._synthetic_symbol(scope, "lambda", node)
                self.node_scopes[node] = symbol
                self.scopes[symbol] = Scope(symbol, scope, "function")
                self._bind_parameter_names(node.args, symbol)
                self._prime_scope_nodes([node.body], symbol)
                continue
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                self._prime_comprehension(node, scope)
                continue
            self._prime_scope_nodes(list(ast.iter_child_nodes(node)), scope)

    def _prime_comprehension(
        self,
        node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
        scope: SymbolId | None,
    ) -> None:
        """Only the first iterable is evaluated in the enclosing scope."""
        first, *rest = node.generators
        self._prime_scope_nodes([first.iter], scope)
        symbol = self._synthetic_symbol(scope, "comprehension", node)
        self.node_scopes[node] = symbol
        self.scopes[symbol] = Scope(symbol, scope, "comprehension")
        for generator in node.generators:
            self.local_names[symbol].update(
                child.id
                for child in ast.walk(generator.target)
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
            )
        scoped_nodes: list[ast.AST] = [first.target, *first.ifs]
        for generator in rest:
            scoped_nodes.extend([generator.iter, generator.target, *generator.ifs])
        if isinstance(node, ast.DictComp):
            scoped_nodes.extend([node.key, node.value])
        else:
            scoped_nodes.append(node.elt)
        self._prime_scope_nodes(scoped_nodes, symbol)

    def _synthetic_symbol(self, scope: SymbolId | None, kind: str, node: ast.expr) -> SymbolId:
        parent = scope.value if scope else self.source.module_id.value
        return self._symbol(f"{parent}.__{kind}_{node.lineno}_{node.col_offset}")

    def _child_symbol(self, scope: SymbolId | None, name: str) -> SymbolId:
        return self._symbol(f"{scope.value if scope else self.source.module_id.value}.{name}")

    def _location(self, node: ast.AST) -> SourceRange:
        if node not in self._locations:
            location = node_range(self.source, node)
            self._locations[node] = self._location_values.setdefault(location, location)
        return self._locations[node]

    def _provenance(self, node: ast.AST) -> Provenance:
        if node not in self._provenances:
            location = self._location(node)
            value = self._provenance_values.get(location)
            if value is None:
                value = Provenance(
                    PYTHON_AST_IDENTITY.name,
                    PYTHON_AST_IDENTITY.version,
                    self.source.content_hash,
                    location,
                )
                self._provenance_values[location] = value
            self._provenances[node] = value
        return self._provenances[node]

    def _written_name(self, node: ast.AST) -> str:
        if node not in self._written_names:
            self._written_names[node] = written_name(node)
        return self._written_names[node]

    def _absolute_import_base(self, module: str | None, level: int) -> str:
        return absolute_import_base(self.source.module_id, self.source.is_package, module, level)

    def _scope_chain(self) -> list[SymbolId | None]:
        result: list[SymbolId | None] = []
        scope = self.current_scope
        while True:
            result.append(scope)
            if scope is None:
                return result
            parent = self.scopes[scope].parent
            if self.scopes[scope].kind in {"function", "comprehension"}:
                while parent is not None and self.scopes[parent].kind == "class":
                    parent = self.scopes[parent].parent
            scope = parent

    def _lookup_type(self, name: str) -> TypeTarget | None:
        state = self._lookup_binding_state(name)
        return state.value_type if state is not None else None

    def _lookup_type_binding(self, name: str) -> BindingState | None:
        for scope in self._scope_chain():
            if (state := self.type_bindings[scope].get(name)) is not None:
                return state
            if name in self.binding_states[scope] or (
                scope is not None and name in self.local_names.get(scope, ())
            ):
                break
        return None

    def _lookup_binding_state(self, name: str) -> BindingState | None:
        if (self._type_resolution_depth or self._type_checking_depth) and (
            state := self._lookup_type_binding(name)
        ) is not None:
            return state
        current = self.current_scope
        if current is not None and name in self.global_names.get(current, ()):
            return self.binding_states[None].get(name) or self._future_binding_state(name)
        if current is not None and name in self.nonlocal_names.get(current, ()):
            scope = self.scopes[current].parent
            while scope is not None:
                if name in self.local_names.get(scope, ()):
                    return self.binding_states[scope].get(name)
                scope = self.scopes[scope].parent
        if current is not None and name in self.local_names.get(current, ()):
            return self.binding_states[current].get(name)
        return self._lookup_enclosing_state(name)

    def _lookup_enclosing_state(self, name: str) -> BindingState | None:
        for scope in self._scope_chain():
            if (state := self.binding_states[scope].get(name)) is not None:
                return state
            if (
                scope is not None
                and (captured := self._closures.lookup(scope, name, self.binding_states))
                is not None
            ):
                return captured
            if (
                scope is None
                and self.current_scope is not None
                and (state := self._future_binding_state(name)) is not None
            ):
                return state
        return None

    def _future_binding_state(self, name: str) -> BindingState | None:
        symbol = self.future_bindings[None].get(name)
        return BindingState(frozenset({symbol}), True, frozenset()) if symbol is not None else None

    def _declare(self, name: str, symbol: SymbolId, binding_id: FactId | None = None) -> None:
        scope = self._binding_scope(name)
        ids: frozenset[FactId] = frozenset({binding_id}) if binding_id else frozenset()
        # Imports and declarations can also appear alongside an assignment
        # alias in another branch. Keep their identity in the same join.
        self._write_binding(
            scope, name, BindingState(frozenset({symbol}), True, ids, alias_target=symbol)
        )

    def _declare_assignment(
        self,
        name: str,
        binding_id: FactId | None = None,
        value_type: TypeTarget | None = None,
        alias_target: TypeTarget | None = None,
        bound_method: TypeTarget | None = None,
    ) -> None:
        scope = self._binding_scope(name)
        symbol = self._child_symbol(scope, name)
        self.variable_symbols.add(symbol)
        ids: frozenset[FactId] = frozenset({binding_id}) if binding_id else frozenset()
        self._write_binding(
            scope,
            name,
            BindingState(frozenset({symbol}), True, ids, value_type, alias_target, bound_method),
        )

    def _binding_scope(self, name: str) -> SymbolId | None:
        scope = self.current_scope
        if scope in self.global_names and name in self.global_names[scope]:
            scope = None
        elif scope in self.nonlocal_names and name in self.nonlocal_names[scope]:
            scope = self.scopes[scope].parent
            while scope is not None and (
                self.scopes[scope].kind == "class" or name not in self.local_names.get(scope, set())
            ):
                scope = self.scopes[scope].parent
        return scope

    def _is_deferred_scope(self) -> bool:
        scope = self.current_scope
        while scope is not None:
            if scope in self.local_names:
                return True
            scope = self.scopes[scope].parent
        return False

    def _resolve(self, node: ast.AST) -> SymbolRef:
        if node not in self._resolutions:
            self._resolutions[node] = self._resolve_uncached(node)
        return self._resolutions[node]

    def _next_fact_id(self, kind: FactKind, subject: str) -> FactId:
        return next_fact_id(
            self.source.module_id.value, self.current_scope, kind, subject, self.occurrences
        )

    def _resolved_binding_ids(self, node: ast.AST) -> tuple[FactId, ...]:
        state = self._lookup_binding_state(node.id) if isinstance(node, ast.Name) else None
        return tuple(sorted(state.binding_ids, key=lambda item: item.value)) if state else ()

    def _resolve_name(self, node: ast.Name, name: str, provenance: Provenance) -> SymbolRef:
        binding = self._lookup_binding_state(node.id)
        if binding is not None:
            if binding.bound_method is not None:
                self._typed_members[node], ref = method_reference(
                    binding.bound_method, name, provenance
                )
                return ref
            candidates = tuple(sorted(binding.candidates, key=lambda item: item.value))
            if len(candidates) > 1:
                return SymbolRef(name, ResolutionState.AMBIGUOUS, None, candidates, provenance)
            if candidates and not binding.definite:
                return SymbolRef(name, ResolutionState.CONDITIONAL, None, candidates, provenance)
            if candidates:
                return SymbolRef(name, ResolutionState.RESOLVED, candidates[0], (), provenance)
        if (
            binding is None
            and node.id in BUILTIN_CALLABLES
            and not any(
                scope is not None and node.id in self.local_names.get(scope, ())
                for scope in self._scope_chain()
            )
        ):
            symbol = self._symbol(f"builtins.{node.id}")
            if self._wildcard_import:
                return SymbolRef(name, ResolutionState.CONDITIONAL, None, (symbol,), provenance)
            return SymbolRef(name, ResolutionState.RESOLVED, symbol, (), provenance)
        return SymbolRef(name, ResolutionState.UNRESOLVED, None, (), provenance)

    def _resolve_uncached(self, node: ast.AST) -> SymbolRef:
        name = self._written_name(node)
        provenance = self._provenance(node)
        if isinstance(node, ast.Lambda):
            return SymbolRef(name, ResolutionState.RESOLVED, self.node_scopes[node], (), provenance)
        if isinstance(node, ast.Name):
            return self._resolve_name(node, name, provenance)
        if isinstance(node, ast.Attribute):
            return self._resolve_attribute(node)
        if isinstance(node, ast.Call) and (target := self._literal_member(node)):
            self._typed_members[node], ref = method_reference(target, name, provenance)
            return ref
        if isinstance(node, (ast.Call, ast.Await)):
            inferred = self._value_type(node)
            if isinstance(inferred, SymbolId):
                return SymbolRef(name, ResolutionState.RESOLVED, inferred, (), provenance)
        return SymbolRef(name, ResolutionState.DYNAMIC, None, (), provenance)

    def _annotation_symbol(self, node: ast.expr | None) -> SymbolId | None:
        target = self._annotation_type(node)
        return target if isinstance(target, SymbolId) else None

    def _annotation_type(self, node: ast.expr | None) -> TypeTarget | None:
        if node is None:
            return None
        if node not in self._annotation_types:
            self._enter_type_resolution()
            try:
                self._annotation_types[node] = annotation_type(
                    node, self._resolve, self._lookup_binding_state
                )
            finally:
                self._leave_type_resolution()
        return self._annotation_types[node]

    def _implicit_alias(self, node: ast.expr) -> TypeTarget | None:
        if not isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.IfExp)) and not (
            isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr)
        ):
            return None
        # Quoted types inside Annotated are valid. An ordinary assignment
        # of a string literal, even in a conditional, is not a type alias.
        return annotation_type(
            node, self._resolve, self._lookup_binding_state, forward=isinstance(node, ast.Subscript)
        )

    def _record_member(self, node: ast.AST, fact_id: FactId) -> None:
        if (owner := self._typed_members.get(node)) is not None:
            self._member_owners.append((fact_id, owner))

    def _capture_type_exports(self) -> None:
        exports: list[tuple[SymbolId, TypeTarget]] = []
        states = self.binding_states[None]
        if self.type_bindings.get(None):
            states = states | self.type_bindings[None]
        for name, state in states.items():
            target = state.alias_target
            alias = self._child_symbol(None, name)
            if target is not None and target != alias:
                exports.append((alias, target))
        self._type_exports = tuple(sorted(exports))

    def type_links(self) -> ModuleTypeLinks:
        return module_type_links(
            self.source.module_id,
            self._type_exports,
            self._annotation_types.values(),
            self._member_owners,
        )

    def _context_provider(
        self, expression: ast.Call, asynchronous: bool
    ) -> ContextManagerProvider | None:
        provider = self._resolve(expression.func)
        if provider.state is not ResolutionState.RESOLVED or provider.symbol is None:
            return None
        configured = self.context_manager_providers.get(provider.symbol)
        if configured:
            return configured
        target = context_item_type(provider.symbol, asynchronous=asynchronous)
        return ContextManagerProvider(provider.symbol, target) if target else None
