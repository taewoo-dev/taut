"""Explain an existing blocking verdict without changing the decision or its identity."""

from __future__ import annotations

from bisect import bisect_left
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, replace

from taut.configuration.catalog import AccessPath, Effect
from taut.domain.facts import CallFact
from taut.domain.findings import EvidenceItem, Finding, RelatedLocation
from taut.domain.ids import SymbolId
from taut.domain.location import SourceRange
from taut.policy.callback_effects import argument_symbol, bind_arguments
from taut.policy.context import PolicyContext

# Diagnostics are best-effort. Exhausting the search budget never weakens a verdict.
_MAX_STATES = 128
_MAX_CALLS = 2048
_MAX_DEPTH = 12

type _Callbacks = tuple[tuple[SymbolId, SymbolId], ...]
type _Path = tuple[tuple[SymbolId, SourceRange], ...]


@dataclass(frozen=True, slots=True)
class _Frame:
    owner: SymbolId
    callbacks: _Callbacks


def _callbacks(
    call: CallFact, owner: SymbolId, inherited: dict[SymbolId, SymbolId], context: PolicyContext
) -> _Callbacks:
    """Follow only callbacks the existing effect index proves are invoked synchronously."""
    index = context.callback_index
    names = index.synchronous.get(owner)
    if not names:
        return ()
    function = index.functions[owner]
    values = bind_arguments(call, function)
    if not values:
        return ()
    bound: list[tuple[SymbolId, SymbolId]] = []
    for name in sorted(names):
        symbol = argument_symbol(values.get(name), context.model)
        if symbol is None:
            continue
        origin = inherited.get(symbol, symbol)
        entry = context.canonical_catalog.entries.get(origin)
        if entry and entry.access_path is AccessPath.DIRECT and Effect.IO_BLOCKING in entry.effects:
            bound.append((SymbolId(f"{function.symbol_id.value}.{name}"), origin))
    return tuple(bound)


def _owned_calls(owner: SymbolId, context: PolicyContext) -> Iterator[CallFact]:
    """Read the function's source-ordered call slice from the existing snapshot."""
    function = context.indexes.functions_by_symbol.get(owner)
    if function is None:
        return
    calls = context.model.calls_in(function.module_id)
    first = bisect_left(calls, function.location.start_line, key=lambda c: c.location.start_line)
    for i in range(first, len(calls)):
        call = calls[i]
        if call.location.start_line > function.location.end_line:
            break
        if call.enclosing_symbol == function.symbol_id and call.ref.symbol is not None:
            yield call


def _edge(
    call: CallFact, bindings: dict[SymbolId, SymbolId], context: PolicyContext
) -> _Frame | SymbolId | None:
    """Return a direct blocking operation, a relevant callee, or no traversable edge."""
    if call.ref.symbol is None:
        return None
    target = context.model.canonical_symbol(call.ref.symbol)
    if target in bindings:
        return bindings[target]
    direct = context.effect_of(call)
    if direct.access_path is AccessPath.APPROVED_WRAPPER:
        return None
    if Effect.IO_BLOCKING in direct.effects:
        return target
    summary = context.function_summary(target)
    if summary is None:
        return None
    callbacks = _callbacks(call, target, bindings, context)
    if callbacks or summary.effect_access.get(Effect.IO_BLOCKING) is AccessPath.DIRECT:
        return _Frame(target, callbacks)
    return None


def _shortest_path(call: CallFact, context: PolicyContext) -> _Path:
    """Breadth first, breaking ties by source order and distinguishing callback bindings."""
    if call.ref.symbol is None:
        return ()
    owner = context.model.canonical_symbol(call.ref.symbol)
    root = _Frame(owner, _callbacks(call, owner, {}, context))
    queue: deque[tuple[_Frame, _Path]] = deque([(root, ())])
    seen = {root}
    remaining = _MAX_CALLS
    while queue:
        frame, path = queue.popleft()
        bindings = dict(frame.callbacks)
        for site in _owned_calls(frame.owner, context):
            remaining -= 1
            if remaining < 0:
                return ()
            edge = _edge(site, bindings, context)
            if isinstance(edge, SymbolId):
                return (*path, (edge, site.location))
            if edge is None or edge in seen or len(path) + 1 >= _MAX_DEPTH:
                continue
            if len(seen) >= _MAX_STATES:
                return ()
            seen.add(edge)
            queue.append((edge, (*path, (edge.owner, site.location))))
    return ()


def explain_blocking(finding: Finding, call: CallFact, context: PolicyContext) -> Finding:
    """Add display-only evidence after computing the original finding fingerprint."""
    direct = context.effect_of(call)
    if Effect.IO_BLOCKING in direct.effects or call.ref.symbol is None:
        return finding
    path = _shortest_path(call, context)
    if not path:
        return replace(finding, message_key="async.possible_blocking_io")
    chain = (call.ref.symbol.value, *(symbol.value for symbol, _ in path))
    return replace(
        finding,
        message_key="async.blocking_path",
        evidence=(*finding.evidence, EvidenceItem("call_chain", chain)),
        related_locations=tuple(
            RelatedLocation(location, symbol.value) for symbol, location in path
        ),
    )
