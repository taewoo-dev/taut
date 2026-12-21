"""Read-only review of a single project or all declared workspace members."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from taut import __version__
from taut.check_runtime import prepare_check_runtime
from taut.domain.location import ConfigPath
from taut.loading.errors import PolicyConfigError
from taut.project_observation import python_files
from taut.review.compare import MemberReview, compare_member
from taut.review.growth import GrowthPolicy
from taut.review.output import Review, render_review
from taut.review.revisions import revision
from taut.workspace import load_workspace, unlisted_workspace_projects

_DEFAULT_GROWTH = GrowthPolicy()


def review_projects(root: Path, config: ConfigPath | None) -> dict[str, Path]:
    if config and not config.is_absolute and not config.value.endswith(".toml"):
        raise PolicyConfigError("Relative review configuration must be a tracked .toml file")
    workspace = load_workspace(root) if config is None else None
    if workspace is None:
        return {".": root}
    unlisted = unlisted_workspace_projects(workspace)
    if unlisted:
        raise PolicyConfigError("Unlisted workspace projects: " + ", ".join(unlisted))
    return {member.path: member.root for member in workspace.members}


def unowned_sources(root: Path, projects: dict[str, Path]) -> set[str]:
    if "." in projects:
        return set()
    prefixes = tuple(f"{name}/" for name in projects)
    return {path for path in python_files(root) if not path.startswith(prefixes)}


def review(
    root: Path,
    base: str,
    head: str | None = None,
    *,
    config: ConfigPath | None = None,
    fail_all: bool = False,
    fail_on_weakening: bool = False,
    growth_policy: GrowthPolicy = _DEFAULT_GROWTH,
) -> Review:
    members: list[MemberReview] = []
    with revision(root, base) as (prior, start), revision(root, head) as (current, end):
        old = review_projects(prior, config)
        new = review_projects(current, config)
        unowned = unowned_sources(current, new) - unowned_sources(prior, old)
        # Unowned files block the workspace, but do not erase evidence from
        # projects whose sources and policies can still be compared.
        for name, path in new.items():
            try:
                members.append(
                    compare_member(
                        name,
                        prepare_check_runtime(old[name], config) if name in old else None,
                        prepare_check_runtime(path, config),
                        fail_all=fail_all,
                        fail_on_weakening=fail_on_weakening,
                        growth_policy=growth_policy,
                    )
                )
            except (ValueError, OSError) as error:
                raise PolicyConfigError(f"review of {name} failed: {error}") from error
        dropped = sorted(old.keys() - new.keys())
    return Review(
        schema_version=1,
        engine_version=__version__,
        kind="review",
        base=start,
        head=end,
        fixed_config=bool(config and config.is_absolute),
        fail_on="all" if fail_all else "new",
        fail_on_weakening=fail_on_weakening,
        members=members,
        growth_policy=growth_policy,
        removed_members=dropped,
        new_unowned=sorted(unowned),
        exit_code=2 if unowned else max(int(bool(dropped)), *(m.exit_code for m in members)),
    )


def run_review(namespace: argparse.Namespace) -> int:
    try:
        result = review(
            Path(namespace.project_root),
            namespace.base,
            namespace.head,
            config=ConfigPath(namespace.config) if namespace.config else None,
            fail_all=namespace.fail_on == "all",
            fail_on_weakening=namespace.fail_on_weakening,
            growth_policy=GrowthPolicy(
                fail_on_complexity=namespace.fail_on_complexity,
                fail_on_resolution_loss=namespace.fail_on_resolution_loss,
                max_fan_out=namespace.max_fan_out,
                fail_on_new_call_risks=namespace.fail_on_new_call_risks,
            ),
        )
    except (OSError, ValueError) as error:
        if namespace.format != "json":
            raise
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "kind": "review",
                    "engine_version": __version__,
                    "exit_code": 2,
                    "error": str(error),
                },
                sort_keys=True,
            )
        )
        return 2
    if namespace.format == "json":
        print(json.dumps(asdict(result), sort_keys=True, ensure_ascii=False, indent=2))
    else:
        print(render_review(result, markdown=namespace.format == "markdown"))
    return result.exit_code
