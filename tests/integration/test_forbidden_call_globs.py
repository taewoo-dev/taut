from __future__ import annotations

from pathlib import Path

import pytest
from tests.utils.session_project import session_project

from taut.check_service import ResidentCheckSession, run_check_request


@pytest.mark.integration
def test_wildcard_policy_edits_recheck_known_and_conditional_calls(tmp_path: Path) -> None:
    request = session_project(tmp_path)
    api = tmp_path / "app/api.py"
    policy = tmp_path / "pyproject.toml"
    policy.write_text(
        policy.read_text().replace("sqlalchemy.ext.asyncio.AsyncSession.execute", "lib.*")
    )
    confirmed = "import lib\nlib.run()\n"
    uncertain = "if flag:\n    from lib import run as maybe\nmaybe()\n"
    with ResidentCheckSession(tmp_path) as session:
        api.write_text(confirmed)
        result = session.check(request)
        assert result.exit_code == 1
        assert [finding.rule_id.value for finding in result.findings] == ["BOUNDARY001"]
        api.write_text(confirmed + uncertain)
        mixed = session.check(request)
        assert mixed.exit_code == 2
        assert mixed.findings == result.findings
        assert mixed.coverage and [gap.reason.code for gap in mixed.coverage.gaps] == [
            "uncertain_symbol"
        ]
        assert mixed.stdout == run_check_request(request).stdout
        api.write_text(uncertain)
        possible = session.check(request)
        assert possible.exit_code == 2 and not possible.findings
        assert possible.coverage and possible.coverage.indeterminate == 1
        policy.write_text(policy.read_text().replace("lib.*", "library.*"))
        clear = session.check(request)
        assert clear.exit_code == 0
        assert clear.stdout == run_check_request(request).stdout
