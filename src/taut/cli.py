"""In-process API with local analysis available for arbitrary argument lists."""

from __future__ import annotations

from collections.abc import Sequence

from taut.cli_core import run

if __name__ == "__main__":
    from taut.cli_entry import main as console_main

    raise SystemExit(console_main())
else:
    from taut import cli_local


def main(argv: Sequence[str] | None = None) -> int:
    return run(argv, cli_local)
