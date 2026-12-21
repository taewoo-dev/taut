"""Compare each function, caller and importer independently across revisions."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace

from taut.domain.reports import CallRisk
from taut.review.complexity import analyze_complexity, compare_complexity
from taut.review.evidence import ResolutionLoss, resolution_losses
from taut.review.measurement import Measurement


@dataclass(frozen=True)
class GrowthPolicy:
    fail_on_complexity: bool = False
    fail_on_resolution_loss: bool = False
    max_fan_out: int | None = None
    fail_on_new_call_risks: bool = False

    def __post_init__(self) -> None:
        if self.max_fan_out is not None and self.max_fan_out < 0:
            raise ValueError("--max-fan-out must be nonnegative")


@dataclass(frozen=True)
class ImportGrowth:
    path: str
    before: int
    after: int
    added: list[str]


@dataclass(frozen=True)
class Growth:
    complexity: list[dict[str, str | int]]
    imports: list[ImportGrowth]
    losses: list[ResolutionLoss]
    new_call_risks: list[CallRisk]

    def reasons(self, policy: GrowthPolicy) -> list[str]:
        reasons: list[str] = []
        if policy.fail_on_complexity and self.complexity:
            reasons.append("Function complexity increased above the review limits")
        if policy.fail_on_resolution_loss and self.losses:
            reasons.append("Previously identified call targets lost")
        if policy.fail_on_new_call_risks and self.new_call_risks:
            reasons.append("New calls with unverified policy evidence")
        if policy.max_fan_out is not None and any(
            change.after > policy.max_fan_out for change in self.imports
        ):
            reasons.append(f"Internal import fan-out increased above {policy.max_fan_out}")
        return reasons


def new_risks(before: Measurement | None, head: Measurement) -> list[CallRisk]:
    """Preserve multiplicity while ignoring shifts in source coordinates."""
    previous = (
        Counter(replace(item, line=0, column=0) for item in before.call_risks)
        if before
        else Counter[CallRisk]()
    )
    additions: list[CallRisk] = []
    for item in head.call_risks:
        key = replace(item, line=0, column=0)
        if previous[key]:
            previous[key] -= 1
        else:
            additions.append(item)
    return additions


def compare_growth(before: Measurement | None, head: Measurement) -> Growth:
    old = before.sources if before else {}
    changed = {p: text for p, text in head.sources.items() if old.get(p) != text}
    previous = {p: old[p] for p in changed if p in old}
    imports: list[ImportGrowth] = []
    for path, targets in sorted(head.imports.items()):
        prior = before.imports.get(path, frozenset()) if before else frozenset[str]()
        if len(targets) > len(prior):
            imports.append(ImportGrowth(path, len(prior), len(targets), sorted(targets - prior)))
    return Growth(
        compare_complexity(analyze_complexity(previous), analyze_complexity(changed)),
        imports,
        resolution_losses(before.evidence, head.evidence) if before else [],
        new_risks(before, head),
    )
