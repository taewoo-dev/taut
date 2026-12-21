from __future__ import annotations

from pathlib import Path

import pytest
from tests.utils.session_project import SESSION_DEPENDENCIES as _DEPENDENCIES
from tests.utils.session_project import session_project as _project

from taut.cache.store import CacheStore
from taut.check_service import ResidentCheckSession, run_check_request


@pytest.mark.integration
def test_cross_module_annotation_edit_invalidates_cached_receivers(tmp_path: Path) -> None:
    request = _project(tmp_path)
    deps = tmp_path / "app" / "deps.py"
    with CacheStore(tmp_path / ".cache") as cache:
        with ResidentCheckSession(tmp_path, cache) as cold:
            baseline = cold.check(request)
        assert baseline.exit_code == 1, baseline.stdout
        assert [v.rule_id.value for v in baseline.findings] == ["BOUNDARY001", "TX001", "TX001"]
        with ResidentCheckSession(tmp_path, cache) as warm:
            cached = warm.check(request)
            assert cached.counters.reparsed_modules == 0
            assert cached.stdout == baseline.stdout
            deps.write_text(_DEPENDENCIES.replace("Annotated[AsyncSession", "Annotated[History"))
            changed = warm.check(request)
            assert changed.counters.reparsed_modules == 1
            assert changed.stdout == run_check_request(request).stdout
            assert changed.exit_code == 0, changed.stdout
            deps.write_text(_DEPENDENCIES)
            reverted = warm.check(request)
            assert reverted.counters.reparsed_modules == 0
            assert reverted.stdout == baseline.stdout


@pytest.mark.integration
def test_uncertain_alias_in_reexport_fails_as_indeterminate(tmp_path: Path) -> None:
    request = _project(tmp_path, _DEPENDENCIES + "\nif debug:\n    Session = History\n")
    result = run_check_request(request)
    assert result.exit_code == 2, result.stdout
    assert not result.findings
    assert result.coverage and result.coverage.indeterminate


@pytest.mark.integration
def test_router_session_operations_are_invariant_under_injection_syntax(tmp_path: Path) -> None:
    request = _project(tmp_path)
    prelude = """from typing import Annotated
from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession
from app.deps import History, db

Db = Annotated[AsyncSession, Depends(db)]
Alias = AsyncSession

async def other(history: History):
    await history.commit()
"""
    receivers = ("AsyncSession", "Annotated[AsyncSession, Depends(db)]", "Db", "Alias")
    operations = {"execute": "BOUNDARY001", "commit": "TX001", "rollback": "TX001"}
    code = prelude
    expected: list[tuple[int, str]] = []
    for index, receiver in enumerate(receivers):
        for call, rule in operations.items():
            code += f"\nasync def handle_{index}_{call}(session: {receiver}, stmt):\n"
            expected.append((code.count("\n"), rule))
            argument = "stmt" if call == "execute" else ""
            code += f"    await session.{call}({argument})\n"
    (tmp_path / "app/api.py").write_text(code)
    result = run_check_request(request)
    assert result.exit_code == 1, result.stdout
    assert result.report and result.report.assurance.complete
    assert result.coverage and not result.coverage.indeterminate
    # ENTRY001 independently flags the SQLAlchemy import and provider injection.
    assert [
        (d.primary_location.start_line, d.rule_id.value)
        for d in result.report.diagnostics
        if d.rule_id.value != "ENTRY001"
    ] == expected
