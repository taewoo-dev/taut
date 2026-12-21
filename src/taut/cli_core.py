from __future__ import annotations

import argparse
import shutil
import sys
from collections.abc import Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Protocol

from taut import __version__
from taut.check_contracts import CheckOutput, CheckRequest
from taut.cli_workspace import CheckOptions, run_workspace_check
from taut.daemon_client import (
    DaemonError,
    check_daemon,
    daemon_status,
    restart_daemon,
    start_daemon,
    stop_daemon,
)
from taut.domain.location import ConfigPath
from taut.loading.errors import PolicyConfigError
from taut.reporting.json import render_configuration_error_json
from taut.reporting.text import DEFAULT_TEXT_WIDTH, MINIMUM_TEXT_WIDTH
from taut.workspace import load_workspace


class LocalCommands(Protocol):
    def run_local_check(
        self, options: CheckOptions, request: CheckRequest, messages: list[str]
    ) -> CheckOutput: ...

    def run_local_command(
        self, namespace: argparse.Namespace, parser: argparse.ArgumentParser
    ) -> int: ...


def _review_options(review: argparse.ArgumentParser) -> None:
    review.add_argument("project_root", nargs="?", default=".")
    review.add_argument("--base", required=True, help="Base commit or ref (exact tree).")
    review.add_argument("--head", help="Head commit or ref. Defaults to the working tree.")
    review.add_argument("--config", help="Relative config in each tree or fixed absolute config.")
    review.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    review.add_argument(
        "--fail-on",
        choices=("new", "all"),
        default="new",
        help="Block new violations and lost evidence, or also block existing violations.",
    )
    review.add_argument(
        "--fail-on-weakening",
        action="store_true",
        help="Also fail on policy relaxations, new suppressions and reduced call evidence.",
    )
    review.add_argument(
        "--fail-on-complexity",
        action="store_true",
        help="Block growth beyond 100 lines or to 10 or more branches per function.",
    )
    review.add_argument(
        "--max-fan-out",
        type=int,
        metavar="N",
        help="Block an increase above N imported internal modules per source file.",
    )
    review.add_argument(
        "--fail-on-new-call-risks",
        action="store_true",
        help="Block new call-site coverage gaps and unverified transaction operations.",
    )
    review.add_argument(
        "--fail-on-resolution-loss",
        action="store_true",
        help="Block when the same call in the same scope loses a known target.",
    )


def _config_options(config: argparse.ArgumentParser) -> None:
    config_commands = config.add_subparsers(dest="config_command", required=True)
    validate = config_commands.add_parser("validate", help="Validate configuration files only.")
    validate.add_argument("project_root", nargs="?", default=".")
    validate.add_argument(
        "--config",
        help=(
            "Use a separate TOML configuration file. By default, discover "
            "pyproject.toml automatically."
        ),
    )
    migrate = config_commands.add_parser(
        "migrate", help="Migrate legacy configuration to the current schema."
    )
    migrate.add_argument("project_root", nargs="?", default=".")
    migrate.add_argument("--config", help="Separate TOML configuration file to migrate.")
    migrate.add_argument("--output", help="New file for the migrated configuration.")
    migrate.add_argument("--force", action="store_true", help="Overwrite the existing output file.")
    explain = config_commands.add_parser("explain", help="Explain the effective configuration.")
    explain.add_argument("project_root", nargs="?", default=".")
    explain.add_argument("--config", help="Separate TOML configuration file to explain.")
    explain.add_argument("--format", choices=("text", "json"), default="text")
    explain.add_argument(
        "--path", help="Show the role and classification evidence for a project-relative file path."
    )
    simplify = config_commands.add_parser(
        "simplify", help="Print compact TOML with equivalent policy settings."
    )
    simplify.add_argument("project_root", nargs="?", default=".")
    simplify.add_argument("--config", help="Configuration file containing [tool.taut] to simplify.")
    schema = config_commands.add_parser(
        "schema", help="Show the configuration contract for AI and tooling."
    )
    schema.add_argument("--format", choices=("text", "json"), default="text")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="taut",
        description="Python backend architecture policy and assurance checks.",
        epilog="Start: taut init . --format json  |  CI: taut check . --format json",
    )
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    check = subparsers.add_parser("check", help="Check Python backend policies.")
    check.add_argument("project_root", nargs="?", default=".")
    check.add_argument(
        "--config",
        help=(
            "Use a separate TOML configuration file. By default, discover "
            "pyproject.toml automatically."
        ),
    )
    check.add_argument("--no-cache", action="store_true")
    check.add_argument("--cache-dir")
    check.add_argument("--daemon", choices=("auto", "never", "required"), default="never")
    check.add_argument("--format", choices=("text", "json"), default="text")
    check.add_argument("--show-inactive", action="store_true")
    check.add_argument("-v", "--verbose", action="store_true")
    check.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    check.add_argument(
        "--width",
        type=int,
        help="Output width. Defaults to terminal width, with a minimum of 60.",
    )
    review = subparsers.add_parser(
        "review", help="Compare source, architecture and policy changes against a Git commit."
    )
    _review_options(review)
    trend = subparsers.add_parser(
        "trend", help="Measure architecture and detection coverage across Git revisions."
    )
    trend.add_argument("project_root", nargs="?", default=".")
    samples = trend.add_mutually_exclusive_group()
    samples.add_argument("--ref", action="append", help="Exact Git ref. Repeat in reporting order.")
    samples.add_argument("--months", type=int, help="Latest active UTC months on HEAD (default 6).")
    trend.add_argument("--worktree", action="store_true", help="Append the local working tree.")
    trend.add_argument("--config", help="Relative config per revision or fixed absolute config.")
    trend.add_argument("--format", choices=("text", "json"), default="text")
    rules = subparsers.add_parser("rules", help="List built-in rules and their descriptions.")
    rules.add_argument("rule_id", nargs="?")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    init = subparsers.add_parser(
        "init", help="Inspect the project and propose a strict configuration for review."
    )
    init.add_argument("project_root", nargs="?", default=".")
    init.add_argument("--config", default="pyproject.toml", help="Configuration path to write.")
    init.add_argument("--answers", help="JSON answers file for init; use - for stdin.")
    init.add_argument(
        "--write",
        action="store_true",
        help="Write configuration only after all required decisions are resolved.",
    )
    init.add_argument("--format", choices=("text", "json"), default="text")
    audit = subparsers.add_parser(
        "audit", help="Audit strict assurance completeness for sources, roles, and features."
    )
    audit.add_argument("project_root", nargs="?", default=".")
    audit.add_argument("--config")
    audit.add_argument("--format", choices=("text", "json"), default="text")
    config = subparsers.add_parser("config", help="Inspect configuration files.")
    _config_options(config)
    cache = subparsers.add_parser("cache", help="Manage the persistent report cache.")
    cache_commands = cache.add_subparsers(dest="cache_command", required=True)
    for name, help_text in (("stats", "Show cache statistics."), ("clean", "Clear the cache.")):
        command_parser = cache_commands.add_parser(name, help=help_text)
        command_parser.add_argument("project_root", nargs="?", default=".")
        command_parser.add_argument("--config")
        command_parser.add_argument("--cache-dir")
    daemon = subparsers.add_parser("daemon", help="Manage the resident analysis daemon.")
    daemon_commands = daemon.add_subparsers(dest="daemon_command", required=True)
    for name in ("start", "status", "stop", "restart"):
        command_parser = daemon_commands.add_parser(name)
        command_parser.add_argument("project_root", nargs="?", default=".")
    return parser


def _string_option(namespace: argparse.Namespace, name: str) -> str:
    value = getattr(namespace, name)
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    return value


def _check_options(namespace: argparse.Namespace) -> CheckOptions:
    root_value = _string_option(namespace, "project_root")
    config_value = namespace.config
    format_value = _string_option(namespace, "format")
    show_inactive = namespace.show_inactive
    verbose = namespace.verbose
    color = _string_option(namespace, "color")
    width = namespace.width
    no_cache = namespace.no_cache
    daemon_mode = namespace.daemon
    cache_dir = Path(namespace.cache_dir).resolve() if namespace.cache_dir else None
    if config_value is not None and not isinstance(config_value, str):
        raise ValueError("config must be a string")
    if not isinstance(show_inactive, bool):
        raise ValueError("show_inactive must be a boolean")
    if not isinstance(verbose, bool):
        raise ValueError("verbose must be a boolean")
    if width is not None and (not isinstance(width, int) or width < MINIMUM_TEXT_WIDTH):
        raise ValueError(f"width must be at least {MINIMUM_TEXT_WIDTH}")
    if daemon_mode not in {"auto", "never", "required"}:
        raise ValueError("daemon mode is invalid")
    return CheckOptions(
        project_root=Path(root_value).resolve(),
        config_path=ConfigPath(config_value) if config_value is not None else None,
        output_format=format_value,
        show_inactive=show_inactive,
        verbose=verbose,
        color=color,
        width=width,
        no_cache=no_cache,
        cache_dir=cache_dir,
        daemon_mode=daemon_mode,
    )


def run_check(options: CheckOptions, local: LocalCommands | None) -> int:
    execute = partial(_execute_check, local=local)
    workspace = load_workspace(options.project_root) if options.config_path is None else None
    if workspace is not None:
        return run_workspace_check(options, workspace, execute)
    result = execute(options)
    sys.stdout.buffer.write(result.stdout)
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
    return result.exit_code


def _execute_check(options: CheckOptions, *, local: LocalCommands | None) -> CheckOutput:
    messages: list[str] = []
    request = _check_request(options)
    if options.daemon_mode != "never":
        try:
            result = check_daemon(request)
        except (DaemonError, OSError, TimeoutError):
            if options.daemon_mode == "required":
                raise
            if options.verbose:
                messages.append("taut daemon: unavailable; using local pipeline")
        else:
            if options.verbose:
                counters = result.counters
                messages.append(
                    "taut daemon: "
                    f"reparsed={counters.reparsed_modules} "
                    f"reused={counters.reused_modules} "
                    f"evaluated={counters.recomputed_evaluations}"
                )
            return _with_messages(result, messages)
    if local is None:
        raise ValueError("Local analysis requires the application entry point.")
    result = local.run_local_check(options, request, messages)
    return _with_messages(result, messages)


def _with_messages(result: CheckOutput, messages: list[str]) -> CheckOutput:
    return replace(result, stderr=result.stderr + _message_bytes(messages))


def _message_bytes(messages: list[str]) -> bytes:
    return ("" if not messages else "\n".join(messages) + "\n").encode()


def _run_daemon(namespace: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    root = Path(namespace.project_root).resolve()
    daemon_command = namespace.daemon_command
    if daemon_command == "start":
        status = start_daemon(root)
        print(f"daemon running: pid={status.pid} port={status.port}")
        return 0
    if daemon_command == "status":
        running = daemon_status(root)
        if running is None:
            print("daemon stopped")
            return 1
        print(f"daemon running: pid={running.pid} port={running.port}")
        return 0
    if daemon_command == "stop":
        stopped = stop_daemon(root)
        print("daemon stopped" if stopped else "daemon not running")
        return 0 if stopped else 1
    if daemon_command == "restart":
        status = restart_daemon(root)
        print(f"daemon running: pid={status.pid} port={status.port}")
        return 0
    parser.error("unknown daemon command")


def run(argv: Sequence[str] | None, local: LocalCommands | None) -> int:
    parser = _parser()
    raw_arguments = tuple(argv) if argv is not None else tuple(sys.argv[1:])
    try:
        namespace = parser.parse_args(argv)
        command = namespace.command
        if command == "daemon":
            return _run_daemon(namespace, parser)
        if command == "check":
            return run_check(_check_options(namespace), local)
        if local is None:
            raise ValueError("Local commands require the application entry point.")
        return local.run_local_command(namespace, parser)
    except (DaemonError, PolicyConfigError, ValueError, OSError) as error:
        message = f"configuration error: {error}"
        if _requests_json(raw_arguments):
            print(render_configuration_error_json(__version__, message))
        else:
            print(message, file=sys.stderr)
        return 2


def _requests_json(arguments: tuple[str, ...]) -> bool:
    return "--format=json" in arguments or any(
        argument == "--format" and index + 1 < len(arguments) and arguments[index + 1] == "json"
        for index, argument in enumerate(arguments)
    )


def _check_request(options: CheckOptions) -> CheckRequest:
    return CheckRequest(
        project_root=options.project_root,
        config_path=options.config_path,
        output_format=options.output_format,
        show_inactive=options.show_inactive,
        verbose=options.verbose,
        use_color=_use_color(options.color),
        width=_output_width(options.width),
    )


def _use_color(mode: str) -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False
    return sys.stdout.isatty()


def _output_width(configured: int | None) -> int:
    if configured is not None:
        return configured
    if not sys.stdout.isatty():
        return DEFAULT_TEXT_WIDTH
    terminal_width = shutil.get_terminal_size(fallback=(DEFAULT_TEXT_WIDTH, 24)).columns
    return max(terminal_width, MINIMUM_TEXT_WIDTH)
