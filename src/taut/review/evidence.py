"""Compact call evidence retained after each check session closes."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from taut.domain.facts import ResolutionState
from taut.domain.findings import Finding
from taut.domain.ids import FactId, FindingFingerprint
from taut.domain.snapshot import AnalysisSnapshot, lexical_only

type Owner = tuple[str, str]
type Occurrence = tuple[Owner, str]


@dataclass(frozen=True)
class CallTarget:
    written: str
    symbol: str


@dataclass(frozen=True)
class Evidence:
    owners: set[Owner]
    targets: dict[FindingFingerprint, CallTarget]
    opaque: dict[Owner, Counter[str]]
    identified: Counter[Occurrence]
    first_opaque_line: dict[Occurrence, int]

    def newly_opaque(self, previous: Evidence) -> tuple[set[Owner], set[str]]:
        """Index changed owners and the operations they can no longer establish."""
        changed: set[Owner] = set()
        operations: set[str] = set()
        for owner, calls in self.opaque.items():
            extra = calls - previous.opaque.get(owner, Counter())
            if extra:
                changed.add(owner)
                operations.update(name.rpartition(".")[-1] for name in extra)
        return changed, operations


def collect_evidence(snapshot: AnalysisSnapshot, findings: tuple[Finding, ...]) -> Evidence:
    """Retain finding subjects and counts of opaque calls, without the snapshot."""
    subjects = {f.subject for f in findings if isinstance(f.subject, FactId)}
    owners: set[Owner] = set()
    calls: dict[FactId, CallTarget] = {}
    opaque: dict[Owner, Counter[str]] = {}
    for module in snapshot.modules.values():
        path = module.module.path.value
        owners.add((path, ""))
        owners.update((path, fn.symbol_id.value) for fn in module.functions)
        owners.update((path, cls.symbol_id.value) for cls in module.classes)
    identified: Counter[Occurrence] = Counter()
    first_opaque_line: dict[Occurrence, int] = {}
    for module in snapshot.modules.values():
        path = module.module.path.value
        functions = {fn.symbol_id for fn in module.functions}
        classes = {cls.symbol_id for cls in module.classes}
        for call in module.calls:
            symbol = call.enclosing_symbol.value if call.enclosing_symbol else ""
            owner = path, symbol
            ref = call.ref
            target = ref.symbol.value if ref.symbol is not None else ""
            if call.id in subjects:
                calls[call.id] = CallTarget(ref.written_name, target)
            # A local binding such as f.proxy.rollback can be resolved to the
            # parameter's lexical name without establishing its runtime type.
            local = lexical_only(call, functions, classes)
            # Renaming the owner or moving a call to another file must not erase
            # the baseline. Count unrelated owners too, so unchanged proxies in
            # other functions can be subtracted when checking possible moves.
            if local or ref.state is not ResolutionState.RESOLVED:
                opaque.setdefault(owner, Counter())[ref.written_name] += 1
                first_opaque_line.setdefault((owner, ref.written_name), call.location.display_line)
            else:
                identified[owner, ref.written_name] += 1
    return Evidence(
        owners,
        {
            f.fingerprint: calls[f.subject]
            for f in findings
            if isinstance(f.subject, FactId) and f.subject in calls
        },
        opaque,
        identified,
        first_opaque_line,
    )


@dataclass(frozen=True)
class ResolutionLoss:
    path: str
    symbol: str
    call: str
    count: int
    example_line: int


def resolution_losses(before: Evidence, after: Evidence) -> list[ResolutionLoss]:
    """Pair missing known targets with extra opaque calls in the same owner.

    The example is a current opaque occurrence. Repeated identical expressions
    cannot be reliably paired by line across edits.
    """
    losses: list[ResolutionLoss] = []
    for owner, calls in sorted(after.opaque.items()):
        extra = calls - before.opaque.get(owner, Counter())
        for name, added in sorted(extra.items()):
            key = owner, name
            lost = before.identified[key] - after.identified[key]
            if lost > 0:
                losses.append(
                    ResolutionLoss(*owner, name, min(lost, added), after.first_opaque_line[key])
                )
    return losses
