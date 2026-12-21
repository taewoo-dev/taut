"""Local analyzer and configuration commands, loaded only when requested."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Generator
from contextlib import contextmanager, suppress
from pathlib import Path

from taut import __version__
from taut.cache import CacheStore
from taut.cache.authenticated import load_user_signing_key
from taut.cache.store import ReportEnvelope
from taut.check_contracts import CheckOutput
from taut.check_runtime import prepare_check_runtime
from taut.check_service import (
    CheckRequest,
    CheckSources,
    discover_check_sources,
    run_check_request,
)
from taut.cli_assurance import run_audit, run_config_schema, run_init, run_rules
from taut.cli_configuration import run_explain, run_simplify, run_workspace_config
from taut.cli_workspace import CheckOptions
from taut.domain.location import ConfigPath
from taut.loading.config_migration import migrate_configuration_text, write_migrated_configuration
from taut.loading.errors import PolicyConfigError
from taut.policy.plugin_environment import plugin_environment_digest
from taut.review.command import run_review
from taut.review.trend import run_trend
from taut.workspace import load_workspace


@contextmanager
def _cache_context(directory: Path, *, enabled: bool) -> Generator[CacheStore | None, None, None]:
    """Best-effort cache resource; cache failures never affect check output."""
    if not enabled:
        yield None
        return
    store = CacheStore(directory, signing_key=load_user_signing_key())
    try:
        store.__enter__()
    except Exception:
        yield None
        return
    try:
        yield store
    finally:
        with suppress(Exception):
            store.__exit__(None, None, None)


def run_local_check(
    options: CheckOptions, request: CheckRequest, messages: list[str]
) -> CheckOutput:
    runtime = prepare_check_runtime(options.project_root, options.config_path)
    config = runtime.config
    enabled = not options.no_cache and config.cache_enabled
    directory = options.cache_dir or (options.project_root / config.cache_directory.value)
    with _cache_context(directory, enabled=enabled) as store:
        if store is None:
            if enabled and options.verbose:
                messages.append("taut cache: error")
            return run_check_request(request, runtime=runtime)

        # Fingerprint exactly the discovery snapshot the check will consume. Re-reading
        # on a miss can otherwise publish a newer report under an older fingerprint.
        sources = discover_check_sources(runtime)
        key = _report_cache_key(request, sources)
        try:
            cached = store.get_report_envelope(key)
        except Exception:
            cached = None
        if cached is not None:
            if options.verbose:
                messages.append("taut cache: hit")
            return CheckOutput(cached.stdout, cached.stderr, cached.exit_code)
        if options.verbose:
            messages.append("taut cache: miss")
        result = run_check_request(request, store, runtime, sources=sources)
        try:
            store.put_report_envelope(
                key,
                ReportEnvelope(
                    1,
                    key,
                    result.stdout,
                    result.stderr,
                    result.exit_code,
                    {
                        "format": options.output_format,
                        "show_inactive": str(options.show_inactive),
                        "verbose": str(options.verbose),
                        "color": options.color,
                        "width": str(options.width),
                    },
                ),
            )
        except Exception:
            if options.verbose:
                messages.append("taut cache: error")
        return result


def _report_cache_key(
    request: CheckRequest,
    sources: CheckSources,
) -> str:
    runtime = sources.runtime
    discovery = sources.discovery
    payload = {
        "schema": 5,
        "engine_version": __version__,
        "decision_digest": runtime.decision_digest,
        # Onboarding contributors also affect strict framework assurance.
        "plugin_environment": plugin_environment_digest(),
        "python_runtime": [sys.version_info.major, sys.version_info.minor],
        "project_root": str(request.project_root.resolve()),
        "config_path": runtime.config.manifest.source.path.value,
        "adapter": {
            "name": runtime.adapter.identity.name,
            "version": runtime.adapter.identity.version,
        },
        "render": {
            "format": request.output_format,
            "show_inactive": request.show_inactive,
            "verbose": request.verbose,
            "use_color": request.use_color,
            "width": request.width,
        },
        "sources": [
            (source.path.value, source.module_id.value, source.is_package, source.content_hash)
            for source in discovery.sources
        ],
        "inventory": sources.inventory,
        "shadowed": [
            entry.path.value
            for entry in discovery.report.entries
            if entry.reason == "shadowed_stub"
        ],
        "issues": [(issue.code, issue.message, issue.cause) for issue in discovery.issues],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def run_local_command(namespace: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    command = namespace.command
    if command == "review":
        return run_review(namespace)
    if command == "trend":
        return run_trend(namespace)
    if command == "init":
        return run_init(namespace)
    if command == "audit":
        return run_audit(namespace)
    if command == "rules":
        return run_rules(namespace)
    if command == "config":
        return _run_config(namespace, parser)
    if command == "cache":
        return _run_cache(namespace)
    parser.error("unknown command")


def _run_config(namespace: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if namespace.config_command == "schema":
        return run_config_schema(namespace.format)
    root = Path(namespace.project_root).resolve()
    config_path = ConfigPath(namespace.config) if namespace.config is not None else None
    workspace = load_workspace(root) if config_path is None else None
    if workspace is not None:
        if namespace.config_command == "simplify" or getattr(namespace, "path", None):
            raise PolicyConfigError("select a workspace member for simplify or explain --path")
        return run_workspace_config(
            workspace, namespace.config_command, getattr(namespace, "format", "text")
        )
    if namespace.config_command == "migrate":
        return _migrate(root, config_path, namespace)
    if namespace.config_command == "simplify":
        return run_simplify(root, config_path)
    if namespace.config_command == "explain":
        return run_explain(root, config_path, namespace.format, namespace.path)
    if namespace.config_command != "validate":
        parser.error("unknown config command")
    config = prepare_check_runtime(root, config_path).config
    print(f"Configuration valid: {config.manifest.source.path} ({config.digest()})")
    return 0


def _migrate(root: Path, config_path: ConfigPath | None, namespace: argparse.Namespace) -> int:
    _, migrated = migrate_configuration_text(root, config_path)
    output = namespace.output
    if output is None:
        print(migrated, end="")
    else:
        write_migrated_configuration(Path(output).resolve(), migrated, force=bool(namespace.force))
    return 0


def _run_cache(namespace: argparse.Namespace) -> int:
    root = Path(namespace.project_root).resolve()
    config_path = ConfigPath(namespace.config) if namespace.config is not None else None
    configured = prepare_check_runtime(root, config_path).config
    directory = (
        Path(namespace.cache_dir).resolve()
        if namespace.cache_dir
        else root / configured.cache_directory.value
    )
    if not (directory / "cache.sqlite3").exists():
        if namespace.cache_command == "clean":
            print("Cache cleared")
        else:
            print("Modules: 0")
            print("Reports: 0")
            print("Bytes: 0")
        return 0
    with CacheStore(directory, signing_key=load_user_signing_key()) as store:
        if namespace.cache_command == "clean":
            store.clean()
            print("Cache cleared")
        else:
            stats = store.stats()
            print(f"Modules: {stats.module_entries}")
            print(f"Reports: {stats.report_entries}")
            print(f"Bytes: {stats.total_bytes}")
    return 0
