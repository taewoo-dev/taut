from __future__ import annotations

from pathlib import Path

import pytest
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.cache.store import CacheStore
from taut.check_service import ResidentCheckSession, run_check_request

_HEADER = "from app.public import Db\nasync def handle(s: Db, flag):\n"


@pytest.mark.integration
def test_stored_method_keeps_transaction_fingerprint_across_edits_and_cache(tmp_path: Path) -> None:
    request = session_project(tmp_path)
    api = tmp_path / "app/api.py"
    deps = tmp_path / "app/deps.py"
    api.write_text(_HEADER + "    await s.rollback()\n")
    with CacheStore(tmp_path / ".cache") as cache:
        with ResidentCheckSession(tmp_path, cache) as cold:
            direct = cold.check(request)
            assert [finding.rule_id.value for finding in direct.findings] == ["TX001"]
            api.write_text(_HEADER + "    undo = s.rollback\n    await undo()\n")
            stored = cold.check(request)
            assert stored.exit_code == 1
            assert [finding.fingerprint for finding in stored.findings] == [
                direct.findings[0].fingerprint
            ]
        with ResidentCheckSession(tmp_path, cache) as warm:
            cached = warm.check(request)
            assert cached.counters.reparsed_modules == 0
            assert cached.stdout == stored.stdout
            deps.write_text(SESSION_DEPENDENCIES + "\nif debug:\n    Session = History\n")
            uncertain = warm.check(request)
            assert uncertain.counters.reparsed_modules == 1
            assert uncertain.exit_code == 2
            assert not uncertain.findings
            assert uncertain.coverage and uncertain.coverage.indeterminate
            assert uncertain.stdout == run_check_request(request).stdout
            deps.write_text(SESSION_DEPENDENCIES + "\nSession = History\n")
            safe = warm.check(request)
            assert safe.exit_code == 0
            assert safe.stdout == run_check_request(request).stdout
            deps.write_text(SESSION_DEPENDENCIES)
            assert warm.check(request).stdout == stored.stdout
