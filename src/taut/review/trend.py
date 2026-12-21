"""Recompute historical measurements with the current engine, one tree at a time."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from taut import __version__
from taut.check_runtime import prepare_check_runtime
from taut.domain.location import ConfigPath
from taut.review.command import review_projects, unowned_sources
from taut.review.complexity import ComplexityTotals, complexity_totals
from taut.review.measurement import RunSummary, measure
from taut.review.revisions import monthly_commits, revision


@dataclass(frozen=True)
class MemberSample:
    member: str
    summary: RunSummary
    findings_by_rule: dict[str, int]
    complexity: ComplexityTotals
    internal_imports: int
    max_fan_out: int
    policy_changed: bool
    lost_sources: list[str]


@dataclass(frozen=True)
class Sample:
    label: str
    revision: str
    members: list[MemberSample]
    removed_members: list[str]
    unowned: list[str]
    error: str | None = None

    @property
    def incomplete(self) -> bool:
        return bool(self.error or self.unowned) or any(
            m.summary.exit_code == 2 for m in self.members
        )


@dataclass(frozen=True)
class _Prior:
    policy: str
    sources: frozenset[str]


def _sample_member(
    name: str, path: Path, config: ConfigPath | None, prior: _Prior | None
) -> tuple[MemberSample, _Prior]:
    current = measure(prepare_check_runtime(path, config))
    state = _Prior(current.summary.policy_digest, frozenset(current.sources))
    counts = Counter(p.diagnostic.rule_id.value for p in current.points if p.active)
    fan_out = [len(targets) for targets in current.imports.values()]
    sample = MemberSample(
        name,
        current.summary,
        dict(sorted(counts.items())),
        complexity_totals(current.sources),
        sum(fan_out),
        max(fan_out, default=0),
        prior is not None and prior.policy != state.policy,
        sorted((prior.sources - state.sources) & current.inventory) if prior else [],
    )
    return sample, state


def trend(
    root: Path,
    *,
    refs: list[str] | None = None,
    months: int = 6,
    worktree: bool = False,
    config: ConfigPath | None = None,
) -> list[Sample]:
    selected: list[tuple[str, str | None]] = []
    if refs:
        selected.extend((ref, ref) for ref in refs)
    else:
        selected.extend(monthly_commits(root, months))
    if worktree:
        selected.append(("WORKTREE", None))
    result: list[Sample] = []
    previous: dict[str, _Prior] = {}
    for label, ref in selected:
        commit = ""
        try:
            with revision(root, ref) as (tree, commit):
                projects = review_projects(tree, config)
                unowned = sorted(unowned_sources(tree, projects))
                current: dict[str, _Prior] = {}
                members: list[MemberSample] = []
                for name, path in projects.items():
                    sample, current[name] = _sample_member(name, path, config, previous.get(name))
                    members.append(sample)
                removed = sorted(previous.keys() - projects.keys())
                point = Sample(label, commit, members, removed, unowned)
                previous = {} if point.incomplete else current
        except (OSError, ValueError) as error:
            # A missing configuration is a gap in history, never a zero count.
            point = Sample(label, commit, [], [], [], str(error))
            previous = {}
        result.append(point)
    return result


def _sample_flags(project: MemberSample) -> str:
    flags: list[str] = []
    if project.summary.exit_code == 2:
        flags.append("incomplete")
    if project.policy_changed:
        flags.append("policy changed")
    if project.lost_sources:
        flags.append(f"sources lost {len(project.lost_sources)}")
    return "  " + ", ".join(flags) if flags else ""


def _render(samples: list[Sample]) -> str:
    lines = [
        f"Taut trend — {__version__}",
        "sample  revision  project  files  enforced  unresolved/calls  complex/functions  "
        "imports  max-fan-out  suppressions  call-risks  lexical-only",
    ]
    for sample in samples:
        prefix = f"{sample.label}  {sample.revision[:12]}"
        if sample.error:
            lines.append(f"{prefix}  incomplete — {sample.error}")
        if sample.unowned:
            lines.append(f"{prefix}  {len(sample.unowned)} unowned Python files")
        for name in sample.removed_members:
            lines.append(f"{prefix}  removed project {name}")
        for project in sample.members:
            run = project.summary
            complexity = project.complexity
            lines.append(
                f"{prefix}  {project.member}  {run.analyzed}  {run.enforced}  "
                f"{run.unresolved_calls}/{run.total_calls}  "
                f"{complexity.over_limit}/{complexity.functions}  "
                f"{project.internal_imports}  {project.max_fan_out}  "
                f"{run.approvals + run.inline_ignores}  "
                f"{sum(run.call_risks_by_rule.values())}  {run.lexical_only_calls}"
                f"{_sample_flags(project)}"
            )
    return "\n".join("".join(c if c.isprintable() else " " for c in line) for line in lines)


def run_trend(namespace: argparse.Namespace) -> int:
    config: ConfigPath | None = None
    try:
        config = ConfigPath(namespace.config) if namespace.config else None
        samples = trend(
            Path(namespace.project_root),
            refs=namespace.ref,
            months=namespace.months if namespace.months is not None else 6,
            worktree=namespace.worktree,
            config=config,
        )
    except (OSError, ValueError) as error:
        samples = [Sample("history", "", [], [], [], str(error))]
    code = 2 if any(sample.incomplete for sample in samples) else 0
    if namespace.format == "json":
        data: dict[str, object] = {
            "kind": "trend",
            "schema_version": 1,
            "engine_version": __version__,
            "fixed_config": bool(config and config.is_absolute),
            "samples": [asdict(s) | {"incomplete": s.incomplete} for s in samples],
            "exit_code": code,
        }
        print(json.dumps(data, sort_keys=True, ensure_ascii=False, indent=2))
    else:
        print(_render(samples))
    return code
