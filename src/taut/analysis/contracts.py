from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from taut.domain.facts import ModuleFacts, SourceKind
from taut.domain.frozen import FrozenMap
from taut.domain.ids import FactId, ModuleId, SymbolId
from taut.domain.issues import EngineIssue
from taut.domain.location import ProjectPath
from taut.domain.relations import ModuleRelations


@dataclass(frozen=True, order=True)
class ProjectRoot:
    value: Path

    def __post_init__(self) -> None:
        if not self.value.is_absolute():
            raise ValueError("project root must be an absolute path")


@dataclass(frozen=True, order=True)
class LanguageSettings:
    language: str = "python"
    target_version: str = "3.12"


@dataclass(frozen=True, order=True)
class ContextManagerProvider:
    symbol: SymbolId
    item_type: SymbolId
    fallback: bool = False


@dataclass(frozen=True, order=True)
class ResolverSettings:
    source_roots: tuple[ProjectPath, ...] = (ProjectPath("."),)
    context_manager_providers: tuple[ContextManagerProvider, ...] = ()

    def __post_init__(self) -> None:
        symbols = tuple(provider.symbol for provider in self.context_manager_providers)
        if len(symbols) != len(set(symbols)):
            raise ValueError("context manager provider symbols must be unique")
        if self.context_manager_providers != tuple(sorted(self.context_manager_providers)):
            raise ValueError("context manager providers must be sorted")


@dataclass(frozen=True, order=True)
class SourceInput:
    path: ProjectPath
    module_id: ModuleId
    kind: SourceKind
    is_policy_target: bool
    is_package: bool
    content: str
    content_hash: str

    def __post_init__(self) -> None:
        if len(self.content_hash) != 64:
            raise ValueError("source content hash must be a sha256 digest")


@dataclass(frozen=True)
class AnalysisRequest:
    project_root: ProjectRoot
    sources: tuple[SourceInput, ...]
    language: LanguageSettings
    resolver: ResolverSettings
    adapter_versions: FrozenMap[str, str]

    def __post_init__(self) -> None:
        identities = tuple(source.module_id for source in self.sources)
        if len(identities) != len(set(identities)):
            raise ValueError("analysis request contains duplicate module ids")
        paths = tuple(source.path.value.casefold() for source in self.sources)
        if len(paths) != len(set(paths)):
            raise ValueError("analysis request contains duplicate or case-conflicting paths")
        if self.sources != tuple(sorted(self.sources, key=lambda source: source.path.value)):
            raise ValueError("analysis sources must be sorted by project path")


@dataclass(frozen=True, order=True)
class AdapterIdentity:
    name: str
    version: str


# A single symbol is proven. A tuple is a set of alternatives, potentially
# including an unknown path even when only one concrete candidate remains.
TypeTarget = SymbolId | tuple[SymbolId, ...]


def type_candidates(target: TypeTarget) -> tuple[SymbolId, ...]:
    return (target,) if isinstance(target, SymbolId) else target


@dataclass(frozen=True, slots=True)
class ReceiverPath:
    """A declared type or factory result followed by typed fields and method calls.

    None represents reading a value. False and True represent calling a
    synchronous method and awaiting an asynchronous one, respectively.
    """

    root: TypeTarget
    awaited: bool | None = None
    steps: tuple[tuple[str, bool | None], ...] = ()
    guarded: tuple[int, ...] = ()
    # Context entry is separate from calling a factory. Index zero denotes
    # the root and each later index identifies a particular method call.
    entered: tuple[tuple[int, bool], ...] = ()
    # Only set on occurrences of a stored attribute. Its local name can
    # differ from the original member on the resolved receiver.
    bound_member: str | None = None
    # Only context entries with no observed replacement can use an
    # injectable field's default as a possible provider.
    default_entries: tuple[int, ...] = ()
    fallback_item: SymbolId | None = None
    invoked_value: bool = False

    @property
    def requires_link(self) -> bool:
        return bool(self.steps or self.awaited is not None or self.entered)


@dataclass(frozen=True, slots=True)
class ManagedItem:
    """A context manager function, callable field, or callable type alias."""

    provider: SymbolId
    asynchronous: bool
    target: TypeTarget
    non_null: TypeTarget | None = None
    factory_alias: bool = False


@dataclass(frozen=True, slots=True)
class FactoryDefault:
    """A dataclass callable default, subject to replacement at construction."""

    owner: SymbolId
    field: str
    provider: SymbolId
    annotation: SymbolId | None = None


@dataclass(frozen=True)
class ModuleTypeLinks:
    """Unlinked module-local evidence, safe to cache independent of importers."""

    exports: tuple[tuple[SymbolId, TypeTarget], ...] = ()
    annotations: tuple[SymbolId, ...] = ()
    members: tuple[tuple[FactId, TypeTarget], ...] = ()
    # Keep function identity distinct from the type of its result. Only
    # matching awaited/synchronous calls consume a result contract.
    returns: tuple[tuple[SymbolId, bool, TypeTarget], ...] = ()
    receiver_members: tuple[tuple[FactId, ReceiverPath], ...] = ()
    non_null_returns: tuple[tuple[SymbolId, bool, TypeTarget], ...] = ()
    fields: tuple[tuple[SymbolId, str, TypeTarget], ...] = ()
    non_null_fields: tuple[tuple[SymbolId, str, TypeTarget], ...] = ()
    # A simple base class plus names shadowed by the subclass.
    receiver_bases: tuple[tuple[SymbolId, SymbolId, tuple[str, ...]], ...] = ()
    initializers: tuple[tuple[SymbolId, SymbolId, tuple[str, ...]], ...] = ()
    initialized_fields: tuple[tuple[SymbolId, str], ...] = ()
    managed_items: tuple[ManagedItem, ...] = ()
    factory_defaults: tuple[FactoryDefault, ...] = ()
    opaque_factories: tuple[SymbolId, ...] = ()
    # Definite module class bindings without dynamic construction and the
    # corresponding field calls. Link external constructors in the consumer.
    constructible: tuple[SymbolId, ...] = ()
    constructed_fields: tuple[tuple[SymbolId, str, SymbolId], ...] = ()
    instance_methods: tuple[tuple[FactId, SymbolId, str], ...] = ()
    callable_returns: tuple[tuple[SymbolId, bool, TypeTarget], ...] = ()
    inferred_returns: tuple[tuple[SymbolId, bool, ReceiverPath], ...] = ()
    # Invoked parameter call, supplied method references, and incomplete evidence.
    callback_sites: tuple[tuple[FactId, tuple[FactId, ...], bool], ...] = ()


@dataclass(frozen=True)
class ModuleAnalysisResult:
    facts: ModuleFacts
    issues: tuple[EngineIssue, ...]
    relations: ModuleRelations = field(default_factory=ModuleRelations)
    type_links: ModuleTypeLinks = field(default_factory=ModuleTypeLinks)


class LanguageAdapter(Protocol):
    identity: AdapterIdentity

    def analyze_module(
        self,
        source: SourceInput,
        resolver: ResolverSettings | None = None,
    ) -> ModuleAnalysisResult: ...

    def analyze_modules(
        self,
        sources: tuple[SourceInput, ...],
        resolver: ResolverSettings,
        workers: int,
    ) -> tuple[ModuleAnalysisResult, ...]: ...
