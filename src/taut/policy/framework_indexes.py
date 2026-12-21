"""Lazy, revision-local lookups for rules that consume project-wide provider facts."""

from __future__ import annotations

from collections.abc import Mapping
from functools import cached_property
from types import MappingProxyType

from taut.analysis.framework.pydantic_facts import (
    PYDANTIC_CONFIGS,
    PYDANTIC_MODELS,
    PydanticConfigFact,
    PydanticModelFact,
)
from taut.analysis.semantic_model import SemanticModel
from taut.configuration.manifest import ClassificationIndex, Zone
from taut.domain.facts import CallFact, ExpressionSummary, FieldFact, FunctionFact
from taut.domain.ids import ModuleId, SymbolId
from taut.policy.indexes import PolicyIndexes

_ROUTER_REGISTRATION_SYMBOLS = (
    SymbolId("fastapi.APIRouter.include_router"),
    SymbolId("fastapi.FastAPI.include_router"),
    SymbolId("fastapi.applications.FastAPI.include_router"),
    SymbolId("fastapi.routing.APIRouter.include_router"),
)


def _argument(call: CallFact, name: str) -> ExpressionSummary | None:
    return next((item.value for item in call.arguments if item.name == name), None)


def has_non_empty_tags(call: CallFact) -> bool:
    tags = _argument(call, "tags")
    return tags is not None and tags.collection_size != 0


def router_tags_by_zone(
    indexes: PolicyIndexes, classification: ClassificationIndex
) -> Mapping[tuple[Zone, SymbolId], bool]:
    """A router needs a registration and every registration in its zone must have tags."""
    tagged: dict[tuple[Zone, SymbolId], bool] = {}
    for registration in _ROUTER_REGISTRATION_SYMBOLS:
        for call in indexes.calls_by_symbol.get(registration, ()):
            router = _argument(call, "router") or next(
                (arg.value for arg in call.arguments if arg.name is None and arg.position == 0),
                None,
            )
            if router is None:
                continue
            zone = classification.get(call.module_id).zone
            for symbol in router.symbols:
                key = (zone, symbol)
                tagged[key] = tagged.get(key, True) and has_non_empty_tags(call)
    return MappingProxyType(tagged)


class FrameworkIndexes:
    def __init__(self, model: SemanticModel) -> None:
        self._model = model
        self._groups: dict[str, dict[ModuleId, tuple[object, ...]]] = {}

    def facts_in(self, capability: str, module_id: ModuleId) -> tuple[object, ...]:
        """Keep provider order and ambiguity. Missing capabilities yield no local facts."""
        if capability not in self._groups:
            groups: dict[ModuleId, list[object]] = {}
            for fact in self._model.capability_values(capability):
                owner = getattr(fact, "module_id", None)
                if isinstance(owner, ModuleId):
                    groups.setdefault(owner, []).append(fact)
            self._groups[capability] = {key: tuple(items) for key, items in groups.items()}
        return self._groups[capability].get(module_id, ())

    @cached_property
    def mapping_functions(self) -> Mapping[SymbolId, FunctionFact]:
        return MappingProxyType(
            {
                self._model.canonical_symbol(function.symbol_id): function
                for module_id in self._model.modules()
                for function in self._model.module(module_id).functions
            }
        )

    @cached_property
    def mapping_fields(self) -> Mapping[SymbolId, FieldFact]:
        return MappingProxyType(
            {
                self._model.canonical_symbol(field.symbol_id): field
                for module_id in self._model.modules()
                for field in self._model.module(module_id).fields
                if field.value is not None
            }
        )

    @cached_property
    def pydantic_models(self) -> frozenset[SymbolId]:
        return frozenset(
            self._model.canonical_symbol(item.symbol)
            for item in self._model.capability_values(PYDANTIC_MODELS)
            if isinstance(item, PydanticModelFact)
        )

    @cached_property
    def pydantic_configs(self) -> Mapping[SymbolId, PydanticConfigFact]:
        return MappingProxyType(
            {
                self._model.canonical_symbol(item.model): item
                for item in self._model.capability_values(PYDANTIC_CONFIGS)
                if isinstance(item, PydanticConfigFact)
            }
        )
