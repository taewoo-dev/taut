"""Bind invoked local function parameters to direct method arguments."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from dataclasses import replace

from taut.analysis.contracts import ModuleTypeLinks
from taut.domain.facts import (
    CallArgument,
    CallFact,
    FunctionFact,
    FunctionParameter,
    GuardKind,
    ModuleFacts,
    SyntaxPosition,
)
from taut.domain.ids import FactId, SymbolId
from taut.domain.relations import ModuleRelations

type _Invocations = dict[SymbolId, list[tuple[CallFact, str]]]
type _MethodArguments = dict[tuple[FactId | None, int | None, str | None, str], FactId]


def _parameter(
    argument: CallArgument, helper: FunctionFact, parameters: dict[str, FunctionParameter]
) -> FunctionParameter | None:
    if argument.name is None:
        if argument.position >= len(helper.parameters):
            return None
        param = helper.parameters[argument.position]
        return param if param.kind in {"positional_only", "positional_or_keyword"} else None
    named = parameters.get(argument.name)
    if named is None or named.kind not in {"keyword_only", "positional_or_keyword"}:
        return None
    return named


def _arguments(call: CallFact, helper: FunctionFact) -> dict[str, int] | None:
    if call.has_keyword_unpack:
        return None
    supplied: dict[str, int] = {}
    parameters = {param.name: param for param in helper.parameters}
    for argument in call.arguments:
        if argument.value.kind == "Starred":
            return None
        param = _parameter(argument, helper, parameters)
        if param is None or param.name in supplied:
            return None
        supplied[param.name] = argument.position
    if any(
        not p.has_default and p.name not in supplied and not p.kind.startswith("var_")
        for p in helper.parameters
    ):
        return None
    return supplied


def _call_targets(
    facts: ModuleFacts, relations: ModuleRelations
) -> tuple[set[FactId], _Invocations]:
    """Keep direct function calls and calls through their lexical parameters distinct."""
    parameters = {b.id: b for b in facts.bindings if b.kind == "parameter"}
    calls = {call.id: call for call in facts.calls}
    definitions = {item.id for item in facts.definitions if item.kind == "function"}
    direct: set[FactId] = set()
    invocations: _Invocations = defaultdict(list)
    for use in relations.use_edges:
        if use.binding_id is None:
            continue
        key = use.context.parent_fact_id
        call = calls.get(key) if key else None
        if not call or call.ref != use.ref:
            continue
        if use.binding_id in definitions:
            direct.add(call.id)
        if use.binding_id not in parameters:
            continue
        param = parameters[use.binding_id]
        if call.enclosing_symbol is not None and call.enclosing_symbol == param.lexical_owner:
            invocations[call.enclosing_symbol].append((call, param.local_name))
    return direct, invocations


def _method_arguments(facts: ModuleFacts, links: ModuleTypeLinks) -> _MethodArguments:
    method_ids = {key for key, _ in links.members}
    local_owners = {item.symbol_id.value for item in facts.classes}
    return {
        (
            ref.context.parent_fact_id,
            ref.context.argument_position,
            ref.context.argument_name,
            ref.ref.written_name,
        ): ref.id
        for ref in facts.references
        if ref.context.position is SyntaxPosition.ARGUMENT
        and (
            ref.id in method_ids
            or (
                ref.ref.symbol is not None
                and ref.ref.symbol.value.rpartition(".")[0] in local_owners
            )
        )
    }


def _eligible_helpers(
    tree: ast.Module, facts: ModuleFacts, invocations: _Invocations
) -> dict[SymbolId, FunctionFact]:
    counts = Counter(fn.symbol_id for fn in facts.functions)
    generators = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(isinstance(child, (ast.Yield, ast.YieldFrom)) for child in ast.walk(node))
    }
    return {
        fn.symbol_id: fn
        for fn in facts.functions
        if fn.symbol_id in invocations
        and counts[fn.symbol_id] == 1
        and not fn.decorators
        and fn.name not in generators
        and fn.context.lexical_owner is None
        and fn.context.guard is GuardKind.UNCONDITIONAL
    }


def _method_source(
    caller: CallFact, position: int | None, methods: _MethodArguments
) -> FactId | None:
    if position is None:
        return None
    argument = caller.arguments[position]
    if argument.value.kind not in {"Name", "Attribute"}:
        return None
    return methods.get((caller.id, position, argument.name, argument.value.written))


def _invocation_sources(
    caller: CallFact,
    helper: FunctionFact,
    invocations: list[tuple[CallFact, str]],
    methods: _MethodArguments,
    immediate: Callable[[CallFact], bool],
) -> Iterator[tuple[CallFact, FactId | None]]:
    """A deferred coroutine does not establish that its callback ran here."""
    if helper.is_async and not immediate(caller):
        return
    supplied = _arguments(caller, helper)
    for invocation, name in invocations:
        if helper.is_async and not immediate(invocation):
            continue
        position = supplied.get(name) if supplied is not None else None
        yield invocation, _method_source(caller, position, methods)


def with_callback_sites(
    tree: ast.Module, facts: ModuleFacts, relations: ModuleRelations, links: ModuleTypeLinks
) -> ModuleTypeLinks:
    if not facts.functions or not (links.members or facts.classes):
        return links
    direct, invocations = _call_targets(facts, relations)
    if not invocations or not direct:
        return links
    methods = _method_arguments(facts, links)
    if not methods:
        return links
    awaited = {
        (node.value.lineno - 1, node.value.col_offset)
        for node in ast.walk(tree)
        if isinstance(node, ast.Await) and isinstance(node.value, ast.Call)
    }

    def immediate(call: CallFact) -> bool:
        return (call.location.start_line, call.location.start_column) in awaited

    helpers = _eligible_helpers(tree, facts, invocations)
    sources: dict[FactId, list[FactId]] = defaultdict(list)
    uncertain: set[FactId] = set()
    for caller in facts.calls:
        if caller.id not in direct or caller.ref.symbol is None or caller.ref.symbol not in helpers:
            continue
        helper = helpers[caller.ref.symbol]
        for invocation, source in _invocation_sources(
            caller, helper, invocations[helper.symbol_id], methods, immediate
        ):
            key = invocation.id
            if (
                invocation.context.guard is not GuardKind.UNCONDITIONAL
                or caller.context.guard is not GuardKind.UNCONDITIONAL
            ):
                uncertain.add(key)
            if source is None:
                uncertain.add(key)
            else:
                sources[key].append(source)
    if not sources:
        return links
    sites = tuple((key, tuple(values), key in uncertain) for key, values in sources.items())
    return replace(links, callback_sites=sites)
