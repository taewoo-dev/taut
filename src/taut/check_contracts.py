"""Check request and result types shared by the CLI, daemon and analysis service."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from taut.domain.location import ConfigPath


@dataclass(frozen=True)
class CheckRequest:
    project_root: Path
    config_path: ConfigPath | None = None
    output_format: str = "text"
    show_inactive: bool = False
    verbose: bool = False
    use_color: bool = False
    width: int = 100


@dataclass(frozen=True)
class StageTiming:
    name: str
    milliseconds: float


@dataclass(frozen=True)
class CheckCounters:
    reparsed_modules: int = 0
    reused_modules: int = 0
    recomputed_providers: int = 0
    reused_providers: int = 0
    recomputed_evaluations: int = 0
    reused_evaluations: int = 0
    full_policy_rerun: bool = False
    recomputed_assembly_modules: int = 0
    reused_project_index: bool = False
    provider_recomputed_modules: tuple[tuple[str, int], ...] = ()
    provider_reused_exports: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckOutput:
    """A rendered check response suitable for CLI, cache and daemon transport."""

    stdout: bytes
    stderr: bytes
    exit_code: int
    timings: tuple[StageTiming, ...] = field(default=(), kw_only=True)
    counters: CheckCounters = field(default_factory=CheckCounters, kw_only=True)
