from __future__ import annotations

from pathlib import Path
from textwrap import indent

import pytest
from tests.utils.session_project import session_project

from taut.check_service import ResidentCheckSession, run_check_request

_HEADER = """\
from app.public import Db
from app.deps import History

async def handle(s: Db, journal: History):
    async def inner():
        await s.rollback()
"""


@pytest.mark.integration
def test_reordering_closure_calls_recomputes_session_ownership(tmp_path: Path) -> None:
    request = session_project(tmp_path)
    source = tmp_path / "app/api.py"
    with ResidentCheckSession(tmp_path) as runner:
        for body, expected_exit in (
            ("await inner()\ns = journal", 1),
            ("s = journal\nawait inner()", 0),
            ("await inner()\ns = journal\nawait inner()", 2),
            ("original = s\ns = journal\nawait inner()\ns = original", 0),
        ):
            source.write_text(_HEADER + indent(body, "    ") + "\n")
            result = runner.check(request)
            assert result.exit_code == expected_exit, result.stdout
            rules = [finding.rule_id.value for finding in result.findings]
            assert rules == (["TX001"] if expected_exit == 1 else [])
            assert result.coverage and bool(result.coverage.indeterminate) == (expected_exit == 2)
            assert result.stdout == run_check_request(request).stdout
