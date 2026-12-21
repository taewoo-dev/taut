from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from taut.analysis.contracts import SourceInput
from taut.analysis.module_identity import module_identity
from taut.configuration.model import ProjectConfiguration
from taut.configuration.source_scope import DEFAULT_EXCLUDE_PATTERNS, IGNORED_DIRECTORY_NAMES
from taut.domain.facts import SourceKind
from taut.domain.ids import ModuleId
from taut.domain.issues import EngineIssue, EngineIssueKind
from taut.domain.location import ProjectPath


@dataclass(frozen=True, order=True)
class DiscoveryEntry:
    path: ProjectPath
    included: bool
    reason: str


@dataclass(frozen=True)
class SourceDiscoveryReport:
    entries: tuple[DiscoveryEntry, ...]


@dataclass(frozen=True)
class SourceDiscoveryResult:
    sources: tuple[SourceInput, ...]
    report: SourceDiscoveryReport
    issues: tuple[EngineIssue, ...]


def discover_sources(
    project_root: Path,
    config: ProjectConfiguration,
) -> SourceDiscoveryResult:
    sources: list[SourceInput] = []
    entries: list[DiscoveryEntry] = []
    issues: list[EngineIssue] = []
    seen_paths: dict[str, ProjectPath] = {}
    seen_modules: dict[ModuleId, tuple[ProjectPath, str]] = {}
    project_root = project_root.resolve()
    candidates, shadowed_stubs = _included_python_paths(
        project_root, (*config.include, *config.force_include)
    )

    valid_roots = _source_roots(project_root, config, issues)
    defaults = len(DEFAULT_EXCLUDE_PATTERNS)
    standard_exclusions = config.exclude[:defaults] == DEFAULT_EXCLUDE_PATTERNS
    extra_exclusions = config.exclude[defaults:] if standard_exclusions else config.exclude

    for relative in candidates:
        absolute_path: Path = project_root / relative
        for source_root, selected_root in valid_roots:
            if selected_root == project_root or absolute_path.is_relative_to(selected_root):
                selected_label = source_root.value
                break
        else:
            continue
        try:
            project_path = ProjectPath(relative.as_posix())
        except ValueError:
            issues.append(_discovery_issue("SOURCE_PATH_INVALID", str(absolute_path)))
            continue
        if absolute_path.is_symlink() and not absolute_path.resolve().is_relative_to(project_root):
            issues.append(_discovery_issue("SOURCE_SYMLINK_OUTSIDE", project_path.value))
            entries.append(DiscoveryEntry(project_path, False, "Symlink outside the project"))
            continue
        # The default patterns match exact directory segments, at any depth.
        ignored = standard_exclusions and not IGNORED_DIRECTORY_NAMES.isdisjoint(
            project_path.value.split("/")[:-1]
        )
        if (ignored or _matches(project_path.value, extra_exclusions)) and not _matches(
            project_path.value, config.force_include
        ):
            entries.append(DiscoveryEntry(project_path, False, "Matches an exclude pattern"))
            continue
        folded = project_path.value.casefold()
        previous_path = seen_paths.get(folded)
        if previous_path is not None:
            subject = f"{previous_path.value} and {project_path.value}"
            issues.append(_discovery_issue("SOURCE_PATH_CONFLICT", subject))
            continue
        source = _read_source(
            project_root, selected_root, absolute_path, relative, project_path, issues
        )
        if source is None:
            continue
        module_id = source.module_id
        previous_module = seen_modules.get(module_id)
        if previous_module is not None:
            previous_path, previous_root = previous_module
            subject = (
                f"module {module_id.value}: {previous_path.value} (root {previous_root}) and "
                f"{project_path.value} (root {selected_label})"
            )
            issues.append(_discovery_issue("SOURCE_MODULE_CONFLICT", subject))
            continue
        seen_paths[folded] = project_path
        seen_modules[module_id] = (project_path, selected_label)
        sources.append(source)
        entries.append(DiscoveryEntry(project_path, True, "Included in analysis"))
    if not sources:
        issues.append(_discovery_issue("NO_SOURCES", "No matching Python files"))
    entries.extend(
        DiscoveryEntry(ProjectPath(path.as_posix()), False, "shadowed_stub")
        for path in shadowed_stubs
    )
    return SourceDiscoveryResult(
        sources=tuple(sorted(sources, key=lambda source: source.path.value)),
        report=SourceDiscoveryReport(tuple(sorted(entries, key=lambda entry: entry.path.value))),
        issues=tuple(sorted(issues, key=lambda issue: (issue.code, issue.message))),
    )


def _source_roots(
    project_root: Path, config: ProjectConfiguration, issues: list[EngineIssue]
) -> list[tuple[ProjectPath, Path]]:
    valid_roots: list[tuple[ProjectPath, Path]] = []
    for source_root in config.source_roots:
        absolute_root = (project_root / source_root.value).resolve()
        if not absolute_root.is_relative_to(project_root):
            issues.append(_discovery_issue("SOURCE_ROOT_OUTSIDE", source_root.value))
            continue
        if not absolute_root.is_dir():
            issues.append(_discovery_issue("SOURCE_ROOT_MISSING", source_root.value))
            continue
        valid_roots.append((source_root, absolute_root))

    # Prefer the most specific root. Preserve configuration order on ties.
    valid_roots.sort(key=lambda pair: len(pair[1].parts), reverse=True)
    return valid_roots


def _read_source(
    project_root: Path,
    selected_root: Path,
    absolute_path: Path,
    relative: Path,
    project_path: ProjectPath,
    issues: list[EngineIssue],
) -> SourceInput | None:
    try:
        relative_source = (
            relative if selected_root == project_root else absolute_path.relative_to(selected_root)
        )
        module_id, is_package = module_identity(relative_source)
        content = absolute_path.read_text()
    except (OSError, UnicodeError, ValueError) as error:
        issues.append(
            _discovery_issue(
                "SOURCE_READ_FAILURE",
                project_path.value,
                error.__class__.__name__,
            )
        )
        return None
    return SourceInput(
        path=project_path,
        module_id=module_id,
        kind=SourceKind.FIRST_PARTY,
        is_policy_target=True,
        is_package=is_package,
        content=content,
        content_hash=hashlib.sha256(content.encode()).hexdigest(),
    )


def _matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatchcase(path, pattern) for pattern in patterns)


def _included_python_paths(
    project_root: Path, patterns: tuple[str, ...]
) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    """Return relative paths, using one directory walk for the default scope."""
    if patterns == ("*.py", "**/*.py", "*.pyi", "**/*.pyi"):
        candidates = _all_python_paths(project_root)
    else:
        candidates = {
            path.relative_to(project_root)
            for pattern in patterns
            for path in project_root.glob(pattern)
            if path.name.endswith((".py", ".pyi")) and path.is_file()
        }
    shadowed = tuple(
        sorted(
            path
            for path in candidates
            if path.suffix == ".pyi" and path.with_suffix(".py") in candidates
        )
    )
    return tuple(sorted(candidates.difference(shadowed))), shadowed


def _all_python_paths(root: Path) -> set[Path]:
    """Mirror recursive glob, including linked files but never descending linked directories."""
    pending = [Path()]
    paths: set[Path] = set()
    while pending:
        relative = pending.pop()
        try:
            with os.scandir(root / relative) as entries:
                children = list(entries)
        except OSError:
            # As with Path.glob, ignore directories that cannot be scanned.
            continue
        for entry in children:
            if entry.is_dir(follow_symlinks=False):
                pending.append(relative / entry.name)
            elif entry.name.endswith((".py", ".pyi")) and entry.is_file():
                paths.add(relative / entry.name)
    return paths


def _discovery_issue(code: str, subject: str, cause: str | None = None) -> EngineIssue:
    return EngineIssue(
        code=code,
        kind=EngineIssueKind.SOURCE_DISCOVERY_FAILURE,
        message=f"Could not include source file in analysis: {subject}",
        location=None,
        cause=cause,
    )
