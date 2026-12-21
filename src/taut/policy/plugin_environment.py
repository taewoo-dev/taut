"""Lightweight plugin metadata lookup, independent of rule-pack loading."""

from __future__ import annotations

import hashlib
import json
from importlib.metadata import entry_points
from typing import Any


def select_entry_points(points: Any, group: str) -> tuple[Any, ...]:
    """Return a stable tuple across Python metadata API generations."""
    if hasattr(points, "select"):
        selected = points.select(group=group)
    elif hasattr(points, "get"):
        selected = points.get(group, ())
    else:
        selected = points
    return tuple(sorted(selected, key=lambda point: (point.name, point.value)))


def plugin_environment_digest() -> str:
    """Fingerprint installed extension entry points without importing their implementations."""
    points = entry_points()
    values: list[dict[str, str]] = []
    for group in (
        "taut.rule_packs.v1",
        "taut.fact_providers.v1",
        "taut.onboarding_contributors.v1",
    ):
        for point in select_entry_points(points, group):
            distribution = getattr(point, "dist", None)
            metadata = getattr(distribution, "metadata", {})
            name = metadata.get("Name", "") if hasattr(metadata, "get") else ""
            values.append(
                {
                    "group": group,
                    "name": str(point.name),
                    "value": str(point.value),
                    "distribution": str(name),
                    "version": str(getattr(distribution, "version", "")),
                }
            )
    encoded = json.dumps(values, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()
