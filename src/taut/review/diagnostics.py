"""Multiset comparison and presentation groups, with no baseline suppression."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from taut.review.measurement import Point


@dataclass(frozen=True)
class Location:
    line: int
    column: int
    message: str
    fingerprint: str


@dataclass(frozen=True)
class Group:
    rule: str
    path: str
    symbol: str
    level: str
    help: str
    locations: list[Location]


type _Key = tuple[str, str, str, str, str]


def _key(point: Point) -> _Key:
    # Fact IDs may move after inserting an unrelated statement. Match within
    # the same owner and path; never collapse distinct occurrence counts.
    d = point.diagnostic
    message = "" if d.rule_id.value == "SIZE001" else d.message
    if d.rule_id.value == "BOUNDARY001" and point.call and point.call.symbol:
        # The display message includes aliases. Compare the actual forbidden
        # operation while preserving distinct boundaries and wildcard matches.
        context = tuple((i.key, i.value) for i in d.evidence if i.key in {"boundary", "role"})
        message = repr((context, point.call.symbol))
    return d.primary_location.path.value, point.symbol, d.rule_id.value, d.level.value, message


def _size(point: Point) -> int:
    for item in point.diagnostic.evidence:
        if item.key == "lines" and isinstance(item.value, int):
            return item.value
    return 0


def _suppression(point: Point) -> str:
    return next(
        (str(item.value) for item in point.diagnostic.evidence if item.key == "approval_key"),
        "inline",
    )


def difference(
    current: tuple[Point, ...],
    prior: tuple[Point, ...],
    *,
    growth: bool = False,
    suppressions: bool = False,
) -> list[Point]:
    """Subtract matching occurrences. A shrinking oversized file isn't a new failure."""
    available = Counter((_key(p), _suppression(p) if suppressions else "") for p in prior)
    sizes = {_key(p): _size(p) for p in prior if p.diagnostic.rule_id.value == "SIZE001"}
    remaining: list[Point] = []
    for point in current:
        key = _key(point)
        match = key, _suppression(point) if suppressions else ""
        if available[match]:
            available[match] -= 1
            if not (growth and key in sizes and _size(point) > sizes[key]):
                continue
        remaining.append(point)
    return remaining


def grouped(points: list[Point]) -> list[Group]:
    buckets: dict[tuple[str, str, str, str, str], list[Location]] = defaultdict(list)
    for point in points:
        d = point.diagnostic
        loc = d.primary_location
        key = (loc.path.value, point.symbol, d.rule_id.value, d.level.value, d.help or "")
        buckets[key].append(
            Location(loc.display_line, loc.display_column, d.message, d.fingerprint.value)
        )
    return [
        Group(rule, path, symbol, level, help_text, locations)
        for (path, symbol, rule, level, help_text), locations in sorted(buckets.items())
    ]
