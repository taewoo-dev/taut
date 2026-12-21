"""Resolve bounded receiver paths from declarations available in the current snapshot."""

from __future__ import annotations

from collections.abc import Callable

from taut.analysis.contracts import ModuleAnalysisResult, ReceiverPath, TypeTarget, type_candidates
from taut.analysis.python.known_types import (
    OPAQUE_TYPES,
    SELF_TYPES,
    context_item_type,
    member_type,
    returned_type,
)
from taut.domain.ids import SymbolId


class ReceiverContracts:
    def __init__(
        self,
        results: tuple[ModuleAnalysisResult, ...],
        canonical: Callable[[SymbolId], TypeTarget | None],
    ) -> None:
        self._canonical = canonical
        self._constructible = {cls for item in results for cls in item.type_links.constructible}
        self._inferred = {
            (function, awaited): path
            for item in results
            for function, awaited, path in item.type_links.inferred_returns
        }
        self._active: set[tuple[SymbolId, bool]] = set()
        self._expansions = 0
        self._bases = {
            owner: (base, frozenset(blocked))
            for item in results
            for owner, base, blocked in item.type_links.receiver_bases
        }
        self._returns = {
            (function, awaited): target
            for item in results
            for function, awaited, target in item.type_links.returns
        }
        self._narrowed_returns = {
            (function, awaited): target
            for item in results
            for function, awaited, target in item.type_links.non_null_returns
        }
        self._fields = {
            (owner, name): target
            for item in results
            for owner, name, target in item.type_links.fields
        }
        self._narrowed_fields = {
            (owner, name): target
            for item in results
            for owner, name, target in item.type_links.non_null_fields
        }
        self._initialize_fields(results)
        self._callables = {
            (symbol, awaited): result
            for item in results
            for symbol, awaited, result in item.type_links.callable_returns
        }
        self._managed = {
            (entry.provider, entry.asynchronous, entry.factory_alias): entry
            for item in results
            for entry in item.type_links.managed_items
        }
        self._annotated = {
            fn.symbol_id
            for item in results
            for fn in item.facts.functions
            if fn.return_annotation is not None
        }
        self._defaults = self._factory_defaults(results)
        self._default_classes = {owner for owner, _, _ in self._defaults}
        self._resolved: dict[ReceiverPath, TypeTarget | None] = {}

    def _initialize_fields(self, results: tuple[ModuleAnalysisResult, ...]) -> None:
        for item in results:
            for owner, name, callee in item.type_links.constructed_fields:
                target = self._canonical(callee)
                if isinstance(target, SymbolId) and target in self._constructible:
                    self._fields.setdefault((owner, name), target)
        self._explicit_initializers(results)

    def _explicit_initializers(self, results: tuple[ModuleAnalysisResult, ...]) -> None:
        initializers = [entry for item in results for entry in item.type_links.initializers]
        if initializers:
            # Explicit Base.__init__(self, ...) transfers its instance writes,
            # never arbitrary class attributes, methods, or properties.
            writes: dict[SymbolId, set[str]] = {}
            for item in results:
                for source, name in item.type_links.initialized_fields:
                    writes.setdefault(source, set()).add(name)
            for owner, provider, blocked in initializers:
                base = self._canonical(provider)
                if not isinstance(base, SymbolId) or base not in writes:
                    continue
                for name in writes[base].difference(blocked):
                    for entries in (self._fields, self._narrowed_fields):
                        if (value := entries.get((base, name))) is not None:
                            entries[owner, name] = value

    def _factory_defaults(
        self, results: tuple[ModuleAnalysisResult, ...]
    ) -> dict[tuple[SymbolId, str, bool], TypeTarget]:
        opaque = {a for item in results for a in item.type_links.opaque_factories}
        defaults: dict[tuple[SymbolId, str, bool], TypeTarget] = {}
        for item in results:
            for source in item.type_links.factory_defaults:
                if source.annotation and self._canonical(source.annotation) not in opaque:
                    continue
                provider = self._canonical(source.provider)
                if not isinstance(provider, SymbolId):
                    continue
                for mode in (False, True):
                    manager = self._managed.get((provider, mode, False))
                    if manager:
                        # The field accepts injection. Even a single known
                        # provider is a candidate, including after a null guard.
                        defaults[source.owner, source.field, mode] = type_candidates(manager.target)
        return defaults

    def resolve(self, path: ReceiverPath) -> TypeTarget | None:
        if path not in self._resolved:
            self._expansions = 0
            self._resolved[path] = self._walk(path)
        return self._resolved[path]

    def _walk(self, path: ReceiverPath) -> TypeTarget | None:
        current = self._map(path.root, self._canonical)
        entries = dict(path.entered)
        current = self._root(current, path, entries.get(0))
        for index, (name, awaited) in enumerate(path.steps, 1):
            if current is None:
                break
            current = self._advance(
                current,
                name,
                awaited,
                index in path.guarded,
                entries.get(index),
                allow_default=index in path.default_entries,
            )
        return current

    def _root(
        self, current: TypeTarget | None, path: ReceiverPath, mode: bool | None
    ) -> TypeTarget | None:
        if current is None or (path.awaited is None and mode is None):
            return current
        if path.invoked_value and path.awaited is not None:
            return self._callable_result(current, path.awaited)
        if (
            path.awaited is False
            and 1 in path.default_entries
            and isinstance(current, SymbolId)
            and current in self._default_classes
        ):
            return current
        target = self._advance(current, None, path.awaited, 0 in path.guarded, mode)
        if (
            target is None
            and path.fallback_item
            and isinstance(current, SymbolId)
            and current not in self._annotated
        ):
            return path.fallback_item
        return target

    def _callable_result(self, value: TypeTarget, awaited: bool) -> TypeTarget | None:
        def invoke(symbol: SymbolId) -> TypeTarget | None:
            method = SymbolId(f"{symbol.value}.__call__")
            target = self._callables.get((symbol, awaited)) or self._returns.get((method, awaited))
            if not target or any(value.value in OPAQUE_TYPES for value in type_candidates(target)):
                return None
            return target

        result = self._map(value, invoke)
        return self._map(result, self._canonical) if result is not None else None

    def _entered_return(self, provider: SymbolId, asynchronous: bool) -> TypeTarget | None:
        # A factory may declare a concrete manager instead of ContextManager[T].
        # Enter only classes known to yield themselves in this exact mode.
        target = self._returns.get((provider, False)) or returned_type(provider)
        if target is None:
            return None
        concrete = self._map(target, self._canonical)
        if concrete is None:
            return None
        return self._map(
            concrete, lambda symbol: context_item_type(symbol, asynchronous=asynchronous)
        )

    def _context_item(
        self,
        owner: SymbolId,
        name: str | None,
        awaited: bool | None,
        guarded: bool,
        entered: bool,
    ) -> TypeTarget | None:
        def managed(provider: SymbolId, *, alias: bool = True) -> TypeTarget | None:
            item = self._managed.get((provider, entered, alias))
            if item:
                return item.non_null if guarded and item.non_null else item.target
            if alias or awaited is not False:
                return None
            return self._entered_return(provider, entered)

        if name is None:
            return managed(owner, alias=awaited is None)
        # A field may refer to a callable type alias imported from
        # another module. Enter its declared manager, never the field.
        field = self._fields.get((owner, name))
        if field is not None:
            alias = self._map(field, self._canonical)
            return self._map(alias, managed) if alias is not None else None
        return managed(SymbolId(f"{owner.value}.{name}"), alias=False)

    def _advance(
        self,
        owners: TypeTarget,
        name: str | None,
        awaited: bool | None,
        guarded: bool,
        entered: bool | None,
        *,
        allow_default: bool = False,
    ) -> TypeTarget | None:
        def lookup(owner: SymbolId) -> TypeTarget | None:
            subject = owner
            if name is not None and owner in self._bases:
                declaration = self._declaring_class(owner, name)
                if declaration is None:
                    return None
                owner = declaration
            if entered is not None:
                if allow_default and name is not None:
                    default = self._defaults.get((owner, name, entered))
                    if default is not None:
                        return default
                return self._context_item(owner, name, awaited, guarded, entered)
            if awaited is None:
                assert name is not None
                key = (owner, name)
                target = self._narrowed_fields.get(key) if guarded else None
                return target or self._fields.get(key) or member_type(owner, name)
            result = self._call(owner, name, awaited, guarded)
            # An inherited fluent method returns the concrete receiver.
            if name and isinstance(result, SymbolId) and result.value in SELF_TYPES:
                return subject
            return result

        value = self._map(owners, lookup)
        return self._map(value, self._canonical) if value is not None else None

    def _call(
        self,
        owner: SymbolId,
        name: str | None,
        awaited: bool,
        guarded: bool,
    ) -> TypeTarget | None:
        function = SymbolId(f"{owner.value}.{name}") if name is not None else owner
        if name is not None and (owner, name) in self._fields:
            field = self._map(self._fields[owner, name], self._canonical)
            return self._callable_result(field, awaited) if field is not None else None
        call = (function, awaited)
        if name is not None and call in self._callables:
            return self._callables[call]
        target = self._narrowed_returns.get(call) if guarded else None
        return target or self._returns.get(call) or self._result(function, awaited)

    def _result(self, function: SymbolId, awaited: bool) -> TypeTarget | None:
        if not awaited and function in self._constructible:
            return function
        key = function, awaited
        path = self._inferred.get(key)
        if path is None:
            return returned_type(function, awaited=awaited)
        # Limit both stack depth and total work for branching factory chains.
        # Cache only complete top-level queries, never a cycle-dependent suffix.
        if key in self._active or len(self._active) >= 16 or self._expansions >= 64:
            return None
        self._expansions += 1
        self._active.add(key)
        try:
            return self._walk(path)
        finally:
            self._active.remove(key)

    def _declaring_class(self, owner: SymbolId, name: str) -> SymbolId | None:
        seen: set[SymbolId] = set()
        delegated = False
        declaring: SymbolId | None = None
        while owner in self._bases:
            if owner in seen:
                return None
            seen.add(owner)
            base, declared = self._bases[owner]
            if name in declared and declaring is None:
                if not delegated:
                    return owner
                declaring = owner
            delegated |= "__init__" in declared
            parent = self._canonical(base)
            if not isinstance(parent, SymbolId):
                return None
            owner = parent
        return (declaring or owner) if not delegated or owner in self._constructible else None

    @staticmethod
    def _map(
        source: TypeTarget, lookup: Callable[[SymbolId], TypeTarget | None]
    ) -> TypeTarget | None:
        if isinstance(source, SymbolId):
            return lookup(source)
        # A missing branch or two different routes to the same receiver
        # cannot turn a possible call into an unconditional one.
        candidates = {
            symbol
            for item in source
            if (value := lookup(item)) is not None
            for symbol in type_candidates(value)
        }
        return tuple(sorted(candidates)) or None
