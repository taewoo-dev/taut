"""CLI composition for explicit multi-project workspaces."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from taut import __version__
from taut.check_contracts import CheckOutput
from taut.domain.location import ConfigPath
from taut.loading.errors import PolicyConfigError
from taut.workspace import TautWorkspace, unlisted_workspace_projects


@dataclass(frozen=True)
class CheckOptions:
    project_root: Path
    config_path: ConfigPath | None
    output_format: str
    show_inactive: bool
    verbose: bool
    color: str
    width: int | None
    no_cache: bool = False
    cache_dir: Path | None = None
    daemon_mode: str = "never"


def run_workspace_check(
    options: CheckOptions,
    workspace: TautWorkspace,
    execute: Callable[[CheckOptions], CheckOutput],
) -> int:
    results: list[tuple[str, CheckOutput]] = []
    unlisted = unlisted_workspace_projects(workspace)
    for member in workspace.members:
        member_cache = options.cache_dir / member.path if options.cache_dir is not None else None
        member_options = replace(options, project_root=member.root, cache_dir=member_cache)
        try:
            result = execute(member_options)
        except (PolicyConfigError, ValueError, OSError) as error:
            raise PolicyConfigError(f"workspace member {member.path}: {error}") from error
        results.append((member.path, result))
    exit_code = max((2 if unlisted else 0), *(result.exit_code for _, result in results))
    if options.output_format == "json":
        payload = {
            "schema_version": 1,
            "engine_version": __version__,
            "kind": "workspace",
            "members": [
                {
                    "path": path,
                    "exit_code": result.exit_code,
                    "report": json.loads(result.stdout),
                }
                for path, result in results
            ],
            "unlisted_projects": unlisted,
            "exit": {
                "code": exit_code,
                "reasons": [
                    f"{path}: exit {result.exit_code}"
                    for path, result in results
                    if result.exit_code != 0
                ]
                + [f"unlisted workspace project: {path}" for path in unlisted],
            },
        }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2))
    else:
        sections = [f"== {path} ==\n{result.stdout.decode().rstrip()}" for path, result in results]
        sections.append(
            "Workspace check complete: "
            + ", ".join(f"{path}=exit {result.exit_code}" for path, result in results)
        )
        if unlisted:
            sections.append("unlisted workspace projects: " + ", ".join(unlisted))
        print("\n\n".join(sections))
    for path, result in results:
        if result.stderr:
            sys.stderr.write(f"[{path}]\n{result.stderr.decode()}")
    return exit_code
