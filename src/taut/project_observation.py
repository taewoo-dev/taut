"""Shared, deterministic project-path observations.

Onboarding, generated configuration, and strict assurance must agree about
which Python files belong to the project and which execution context owns a
file.  Keep those decisions here rather than reimplementing path heuristics in
each caller.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from taut.configuration.source_scope import IGNORED_DIRECTORY_NAMES


@dataclass(frozen=True, order=True)
class PathObservation:
    zone: str
    kind: str
    confidence: str
    evidence: str


def is_ignored_path(path: Path | PurePosixPath) -> bool:
    return any(part in IGNORED_DIRECTORY_NAMES for part in path.parts)


def observe_path(path: str) -> PathObservation:
    """Return one exclusive execution context for a project-relative path."""
    source = PurePosixPath(path)
    directories = tuple(part.lower() for part in source.parts[:-1])
    stem = source.stem.lower()
    if {"test", "tests"}.intersection(directories) or stem == "conftest":
        return PathObservation("test", "test_path", "high", path)
    if "migrations" in directories or "alembic" in directories:
        return PathObservation("migration", "migration_path", "high", path)
    if "scripts" in directories:
        return PathObservation("script", "script_path", "medium", path)
    return PathObservation("prod", "production_path", "high", path)


def python_files(root: Path, force_include: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Enumerate sources and stubs once, pruning ignored trees when safe."""
    paths: list[str] = []
    for directory, children, files in root.walk():
        if not force_include:
            children[:] = [name for name in children if name not in IGNORED_DIRECTORY_NAMES]
        relative = directory.relative_to(root)
        ignored = is_ignored_path(relative)
        for name in files:
            if not name.endswith((".py", ".pyi")):
                continue
            path = (relative / name).as_posix()
            if ignored and not any(fnmatchcase(path, pattern) for pattern in force_include):
                continue
            # Path.walk includes symlinks to directories and broken links in files.
            if (directory / name).is_file():
                paths.append(path)
    return tuple(sorted(paths))
