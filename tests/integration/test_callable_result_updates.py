from __future__ import annotations

from pathlib import Path

import pytest
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.cache.store import CacheStore
from taut.check_service import ResidentCheckSession, run_check_request


@pytest.mark.integration
def test_callable_alias_edit_relinks_cached_consumers(tmp_path: Path) -> None:
    initial = (
        SESSION_DEPENDENCIES
        + "\nfrom typing import Callable\ntype Factory = Callable[[], AsyncSession]\n"
    )
    request = session_project(tmp_path, initial)
    provider = tmp_path / "app/deps.py"
    (tmp_path / "app/public.py").write_text("from app.deps import Factory as Provider\n")
    (tmp_path / "app/api.py").write_text(
        "from app.public import Provider\n"
        "async def handle(acquire: Provider):\n    await acquire().commit()\n"
    )
    with CacheStore(tmp_path / ".cache") as cache:
        with ResidentCheckSession(tmp_path, cache) as cold:
            before = cold.check(request)
            assert before.exit_code == 1 and len(before.findings) == 1, before.stdout
        with ResidentCheckSession(tmp_path, cache) as warm:
            restored = warm.check(request)
            assert restored.counters.reparsed_modules == 0 and restored.stdout == before.stdout
            provider.write_text(initial.replace("[[], AsyncSession]", "[[], History]"))
            after = warm.check(request)
            assert after.counters.reparsed_modules == 1
            assert after.exit_code == 0 and not after.findings, after.stdout
            assert after.stdout == run_check_request(request).stdout
            provider.write_text(initial)
            reverted = warm.check(request)
            assert reverted.counters.reparsed_modules == 0 and reverted.stdout == before.stdout
