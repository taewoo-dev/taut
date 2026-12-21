"""Separate the effects of changing source from changing policy."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

from taut.check_runtime import CheckRuntime
from taut.domain.reports import CallRisk
from taut.review.diagnostics import Group, difference, grouped
from taut.review.evidence import ResolutionLoss
from taut.review.growth import GrowthPolicy, ImportGrowth, compare_growth
from taut.review.measurement import Measurement, Point, RunSummary, measure
from taut.review.policy import compare_policy


@dataclass(frozen=True)
class DependencyChange:
    source: str
    target: str
    before: int
    after: int


@dataclass(frozen=True)
class Scope:
    added: list[str]
    deleted: list[str]
    lost: list[str]
    moved_outside: dict[str, str]
    reassigned: list[str]
    new_outside_scope: list[str]


@dataclass(frozen=True)
class MemberReview:
    member: str
    base: RunSummary | None
    head: RunSummary
    head_with_base_policy: RunSummary | None
    scope: Scope
    policy_changes: list[dict[str, str]]
    introduced: list[Group]
    existing: list[Group]
    resolved: list[Group]
    retired: list[Group]
    unverified: list[Group]
    policy_hidden: list[Group]
    policy_added: list[Group]
    newly_ignored: list[Group]
    complexity: list[dict[str, str | int]]
    dependencies: list[DependencyChange]
    fan_out_growth: list[ImportGrowth]
    resolution_losses: list[ResolutionLoss]
    new_call_risks: list[CallRisk]
    exit_code: int
    reasons: list[str]


def _move_key(source: str) -> str:
    """Ignore comments and layout when comparing possible moves out of scope."""
    try:
        tree = ast.parse(source)
        return ast.dump(tree) if tree.body else ""
    except (SyntaxError, RecursionError, ValueError):
        return ""


def _moved_outside(
    root: Path, sources: dict[str, str], deleted: set[str], outside: list[str]
) -> dict[str, str]:
    """Match unchanged Python code moved under an existing exclusion."""
    if not deleted or not outside:
        return {}
    candidates: dict[str, list[str]] = defaultdict(list)
    for old in sorted(deleted, reverse=True):
        if key := _move_key(sources[old]):
            candidates[key].append(old)
    if not candidates:
        return {}
    # Bound reads of excluded files while allowing a new header or reformat.
    limit = max(len(sources[old]) for old in deleted) * 2 + 8192
    moved: dict[str, str] = {}
    for path in outside:
        target = root / path
        if target.is_symlink() or not target.resolve().is_relative_to(root):
            continue
        try:
            with target.open() as stream:
                content = stream.read(limit + 1)
        except UnicodeError:
            continue
        if len(content) <= limit:
            matches = candidates.get(_move_key(content))
            if matches:
                moved[matches.pop()] = path
    return moved


def _scope(root: Path, before: Measurement | None, fixed: Measurement, head: Measurement) -> Scope:
    old = before.roles if before else {}
    current = head.roles
    # Deleting a source is distinct from keeping it in the tree but excluding
    # it. Include newly introduced files covered only under the former policy.
    missing = (old.keys() | fixed.roles.keys()) - current.keys()
    physical = head.inventory | fixed.inventory
    previous = before.inventory if before else frozenset[str]()
    outside = sorted((head.inventory - previous) - current.keys())
    deleted = (old.keys() - current.keys()) - physical
    moved = _moved_outside(root, before.sources, deleted, outside) if before else {}
    return Scope(
        new_outside_scope=outside,
        added=sorted(current.keys() - old.keys()),
        deleted=sorted(deleted - moved.keys()),
        lost=sorted((missing & physical) | moved.keys()),
        moved_outside=moved,
        reassigned=[
            f"{path} ({old[path]} -> {current[path]})"
            for path in sorted(old.keys() & current.keys())
            if old[path] != current[path]
        ],
    )


def _dependencies(before: Measurement | None, head: Measurement) -> list[DependencyChange]:
    old: Counter[tuple[str, str]] = before.edges if before else Counter()
    changes: list[DependencyChange] = []
    for pair in sorted(old.keys() | head.edges.keys()):
        previous, current = old.get(pair, 0), head.edges[pair]
        if current != previous:
            changes.append(DependencyChange(*pair, previous, current))
    return changes


def _controlled_run(
    base_runtime: CheckRuntime | None,
    head_runtime: CheckRuntime,
    before: Measurement | None,
    head: Measurement,
) -> tuple[Measurement, list[dict[str, str]]]:
    changes: list[dict[str, str]] = []
    fixed = head
    if base_runtime and before and base_runtime.config.digest() != head.summary.policy_digest:
        # Reuse the *loaded* base config, including inherited configuration,
        # providers, decision digest and registry. Never read it from HEAD.
        fixed = measure(replace(base_runtime, project_root=head_runtime.project_root))
        if (
            base_runtime.config.force_include == head_runtime.config.force_include
            and fixed.inventory != head.inventory
        ):
            raise ValueError("source inventory changed during policy comparison")
        assignments: set[tuple[str, str, str, str]] = set()
        for path in fixed.sources.keys() & head.sources.keys():
            if fixed.sources[path] != head.sources[path]:
                raise ValueError(f"source changed during policy comparison: {path}")
            if path in before.sources and (
                fixed.roles[path] != head.roles[path] or fixed.zones[path] != head.zones[path]
            ):
                assignments.add(
                    (fixed.roles[path], head.roles[path], fixed.zones[path], head.zones[path])
                )
        changes = compare_policy(
            base_runtime.config,
            head_runtime.config,
            assignments=assignments,
            expanded=head.sources.keys() - fixed.sources.keys() - before.sources.keys(),
        )

    return fixed, changes


def _outcomes(
    before: Measurement | None,
    fixed: Measurement,
    head: Measurement,
    prior: tuple[Point, ...],
) -> tuple[list[Point], list[Point], list[Point]]:
    """Only credit removals with comparable scope and call resolution."""
    resolved: list[Point] = []
    retired: list[Point] = []
    unverified: list[Point] = []
    if before is None or before.summary.exit_code == 2 or head.summary.exit_code == 2:
        return resolved, retired, unverified
    # A new path may require a new role and make the hypothetical run incomplete.
    # We can still identify evidence lost between the two actual revisions.
    comparable = fixed.summary.exit_code != 2
    compared = fixed if comparable else head
    weaker, operations = compared.evidence.newly_opaque(before.evidence)
    if compared is not head:
        changed, added = head.evidence.newly_opaque(before.evidence)
        weaker.update(changed)
        operations.update(added)
    for point in difference(prior, compared.points):
        path, _ = point.owner
        missing = point.owner in before.evidence.owners and point.owner not in head.evidence.owners
        # Loss of evidence takes precedence over a change in classification.
        # Across owners require a matching operation as well as a missing owner.
        # A new unrelated proxy elsewhere cannot veto a proven local repair.
        if point.call and (
            point.owner in weaker
            or (
                missing
                and any(
                    name.rpartition(".")[-1] in operations
                    for name in (point.call.written, point.call.symbol)
                )
            )
        ):
            unverified.append(point)
            continue
        if not comparable:
            continue
        if (
            path not in fixed.sources
            or before.roles.get(path) != head.roles.get(path)
            or before.zones.get(path) != head.zones.get(path)
            or missing
        ):
            retired.append(point)
        else:
            resolved.append(point)
    return resolved, retired, unverified


def _gate(
    before: Measurement | None,
    head: Measurement,
    new: list[Point],
    hidden: list[Point],
    scope: Scope,
    *,
    fail_all: bool,
    weakened: bool,
    evidence_loss: bool,
) -> tuple[int, list[str]]:
    reasons: list[str] = []
    if head.summary.exit_code == 2:
        reasons.append("Head analysis incomplete")
    if before and before.summary.exit_code == 2:
        reasons.append("Base analysis incomplete")
    incomplete = bool(reasons)
    if fail_all and head.summary.enforced:
        reasons.append("Active enforced findings")
    elif any(p.enforced for p in new):
        reasons.append("New enforced findings")
    if any(p.enforced for p in hidden):
        reasons.append("Enforced findings hidden by policy")
    if scope.lost:
        reasons.append("Sources dropped from analysis")
    if evidence_loss:
        reasons.append("Reduced call evidence for previous findings")
    if weakened:
        reasons.append("Policy weakened or new suppression")
    return (2 if incomplete else int(bool(reasons))), reasons


def compare_member(
    member: str,
    base_runtime: CheckRuntime | None,
    head_runtime: CheckRuntime,
    *,
    fail_all: bool,
    fail_on_weakening: bool,
    growth_policy: GrowthPolicy,
) -> MemberReview:
    before = measure(base_runtime) if base_runtime else None
    old = before.points if before else ()
    head = measure(head_runtime)
    fixed, changes = _controlled_run(base_runtime, head_runtime, before, head)
    prior = tuple(p for p in old if p.active)
    current = tuple(p for p in head.points if p.active)
    controlled = tuple(p for p in fixed.points if p.active)
    new = difference(current, prior, growth=True)
    introduced = {id(p) for p in new}
    # Adding a formerly missing role completes the policy. Explicit, budgeted
    # suppressions have a separate review channel and optional strict gate.
    hidden = [
        p
        for p in difference(controlled, head.points)
        if p.diagnostic.rule_id.value != "ARCH000"
        or head.roles.get(p.diagnostic.primary_location.path.value) in {None, "(unclassified)"}
    ]
    activated = difference(current, controlled)
    ignored = difference(
        tuple(p for p in head.points if not p.active),
        tuple(p for p in old if not p.active),
        suppressions=True,
    )
    # A suppression, scope withdrawal or failed analysis is not a source fix.
    scope = _scope(head_runtime.project_root, before, fixed, head)
    resolved, retired, unverified = _outcomes(before, fixed, head, prior)
    code, reasons = _gate(
        before,
        head,
        new,
        hidden,
        scope,
        fail_all=fail_all,
        weakened=fail_on_weakening
        and (
            any(change["impact"] == "weakened" or "weakening" in change for change in changes)
            or bool(ignored)
        ),
        evidence_loss=any(p.enforced for p in unverified)
        or (fail_on_weakening and bool(unverified)),
    )
    growth = compare_growth(before, head)
    if code != 2:
        reasons.extend(growth.reasons(growth_policy))
        code = int(bool(reasons))
    return MemberReview(
        member=member,
        base=before.summary if before else None,
        head=head.summary,
        head_with_base_policy=fixed.summary if fixed is not head else None,
        scope=scope,
        policy_changes=changes,
        introduced=grouped(new),
        existing=grouped([p for p in current if id(p) not in introduced]),
        resolved=grouped(resolved),
        retired=grouped(retired),
        unverified=grouped(unverified),
        policy_hidden=grouped(hidden),
        policy_added=grouped(activated),
        newly_ignored=grouped(ignored),
        complexity=growth.complexity,
        fan_out_growth=growth.imports,
        resolution_losses=growth.losses,
        new_call_risks=growth.new_call_risks,
        dependencies=_dependencies(before, head),
        exit_code=code,
        reasons=reasons,
    )
