from __future__ import annotations

from pathlib import Path

import pytest
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.cache.store import CacheStore
from taut.check_service import ResidentCheckSession, run_check_request

_PROVIDER = """
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

@asynccontextmanager
async def acquire() -> AsyncIterator[Session]:
    yield resource
"""
_PUBLIC = """\
from app.deps import acquire as supplier
from typing import Callable, Any
from dataclasses import dataclass

@dataclass(frozen=True)
class Settings:
    connection: Callable[[], Any] = supplier
"""
_API = """\
from app.public import Settings

async def handle(options: Settings):
    async with options.connection() as client:
        await client.commit()
"""


@pytest.mark.integration
def test_change_of_dataclass_default_supplier_relinks_cached_importers(tmp_path: Path) -> None:
    initial = SESSION_DEPENDENCIES + _PROVIDER
    request = session_project(tmp_path, initial)
    provider = tmp_path / "app/deps.py"
    (tmp_path / "app/public.py").write_text(_PUBLIC)
    (tmp_path / "app/api.py").write_text(_API)
    with CacheStore(tmp_path / ".cache") as cache:
        with ResidentCheckSession(tmp_path, cache) as cold:
            uncertain = cold.check(request)
            assert uncertain.exit_code == 2 and not uncertain.findings, uncertain.stdout
        with ResidentCheckSession(tmp_path, cache) as warm:
            restored = warm.check(request)
            assert restored.counters.reparsed_modules == 0
            assert restored.stdout == uncertain.stdout
            provider.write_text(initial.replace("AsyncIterator[Session]", "AsyncIterator[History]"))
            safe = warm.check(request)
            assert safe.counters.reparsed_modules == 1
            assert safe.exit_code == 0 and not safe.findings, safe.stdout
            assert safe.stdout == run_check_request(request).stdout
            provider.write_text(initial)
            reverted = warm.check(request)
            assert reverted.counters.reparsed_modules == 0
            assert reverted.stdout == uncertain.stdout
