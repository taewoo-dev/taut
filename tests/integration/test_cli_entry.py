"""Exercise both installed and module command paths in fresh interpreters."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from taut.cli_entry import needs_local_commands


@pytest.mark.parametrize(
    "argv, required",
    [
        (["--version"], False),
        (["daemon", "status"], False),
        (["check", "--daemon=required"], False),
        (["check", "--", "--daemon=required"], True),
        (["check", "--daemon=required", "--", "--daemon=never"], False),
        (["check", ".", "--daemon", "required"], False),
        (["check", "--daemon", "required", "--daemon", "never"], True),
        (["check", "--daemon", "auto"], True),
        (["check", "--daemon=never"], True),
        (["check", "--da", "required"], True),
        (["check", "."], True),
        (["review", ".", "--base", "HEAD"], True),
    ],
)
def test_dispatch_keeps_local_fallback_when_needed(argv: list[str], required: bool) -> None:
    assert needs_local_commands(argv) is required


def test_installed_and_module_entry_points_have_the_same_local_check() -> None:
    fixture = Path(__file__).resolve().parents[1] / "fixtures/installed_smoke"
    args = ["check", str(fixture), "--format", "json", "--no-cache"]
    probe = "from taut.cli_entry import main; raise SystemExit(main())"
    results = [
        subprocess.run([sys.executable, *entry, *args], capture_output=True, timeout=30)
        for entry in (["-m", "taut.cli"], ["-c", probe])
    ]
    assert all(result.returncode == 0 and not result.stderr for result in results)
    assert results[0].stdout == results[1].stdout and results[0].stdout
