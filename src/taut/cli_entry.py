"""Console composition. Keep daemon-only invocations independent of the analyzer."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from taut.cli_core import LocalCommands, run


def needs_local_commands(arguments: Sequence[str]) -> bool:
    """Choose the lightweight client only when local execution is impossible.

    argparse still owns validation. Repeated or abbreviated flags, and auto
    mode with its local fallback, use the full application.
    """
    if not arguments or arguments[0] in {"daemon", "--version", "--help", "-h"}:
        return False
    if arguments[0] != "check":
        return True
    if "--" in arguments:
        arguments = arguments[: arguments.index("--")]
    options = [i for i, arg in enumerate(arguments) if arg.startswith("--d")]
    if len(options) != 1:
        return True
    index = options[0]
    return not (
        arguments[index] == "--daemon=required"
        or (
            arguments[index] == "--daemon"
            and index + 1 < len(arguments)
            and arguments[index + 1] == "required"
        )
    )


_commands: LocalCommands | None
if needs_local_commands(sys.argv[1:]):
    from taut import cli_local

    _commands = cli_local
else:
    _commands = None


def main() -> int:
    return run(None, _commands)
