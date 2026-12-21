from __future__ import annotations

from pathlib import Path

import pytest
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.cache.store import CacheStore
from taut.check_service import ResidentCheckSession, run_check_request

_CONTRACT = """
class Journal:
    async def commit(self): pass
    async def execute(self, stmt): pass

class Pool:
    @property
    def writer(self) -> Session: ...

class Base:
    def pool(self) -> Pool: ...

class Context(Base): pass

async def create() -> Context: ...
"""
_API = """\
from app.public import create

async def handle(stmt):
    ctx = await create()
    writer = ctx.pool().writer
    await writer.execute(stmt)
    await writer.commit()
"""
_PROVIDER = """
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator
class Journal: pass

@asynccontextmanager
async def create() -> AsyncIterator[Session]:
    yield resource
"""
_CALLABLE = """
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
class Journal: pass

Factory = Callable[[], AbstractAsyncContextManager[Session]]
class create:
    factory: Factory
"""
_ENTER = """\
from app.public import create

async def handle(stmt):
    async with create() as writer:
        await writer.execute(stmt)
        await writer.commit()
"""
_FIELD = _ENTER.replace("handle(stmt)", "handle(stmt, deps: create)").replace(
    "with create()", "with deps.factory()"
)
_LOOKUP = """\
from app.public import create as Writer

async def handle(stmt, options: dict[str, Writer]):
    writer = options.get("primary")
    if writer is None:
        return
    await writer.execute(stmt)
    await writer.commit()
"""


@pytest.mark.integration
@pytest.mark.parametrize(
    "contract,api",
    [
        (_CONTRACT, _API),
        (_PROVIDER, _ENTER),
        (_CALLABLE, _FIELD),
        ("class Journal: pass\ncreate = Session\n", _LOOKUP),
    ],
    ids=["property", "contextmanager", "callable-field", "mapping-lookup"],
)
@pytest.mark.parametrize("stored", [False, True], ids=["direct", "stored"])
def test_return_contract_relinks_cached_callers_without_reparsing(
    tmp_path: Path, contract: str, api: str, stored: bool
) -> None:
    if stored:
        indent = "        " if "async with" in api else "    "
        api = api.replace(
            "await writer.execute(stmt)", f"run = writer.execute\n{indent}await run(stmt)"
        )
        api = api.replace("await writer.commit()", f"save = writer.commit\n{indent}await save()")
    deps = tmp_path / "app/deps.py"
    request = session_project(tmp_path, SESSION_DEPENDENCIES + contract)
    (tmp_path / "app/public.py").write_text("from app.deps import create")
    (tmp_path / "app/api.py").write_text(api)
    with CacheStore(tmp_path / ".cache") as cache:
        with ResidentCheckSession(tmp_path, cache) as cold:
            baseline = cold.check(request)
            assert baseline.exit_code == 1, baseline.stdout
            assert [item.rule_id.value for item in baseline.findings] == ["BOUNDARY001", "TX001"]
        with ResidentCheckSession(tmp_path, cache) as warm:
            cached = warm.check(request)
            assert cached.counters.reparsed_modules == 0
            assert cached.stdout == baseline.stdout
            for result_type, expected in (("Journal", 0), ("Journal | Session", 2)):
                deps.write_text(SESSION_DEPENDENCIES + contract.replace("Session", result_type))
                changed = warm.check(request)
                assert changed.counters.reparsed_modules == 1
                assert changed.stdout == run_check_request(request).stdout
                assert not changed.findings
                assert changed.exit_code == expected, changed.stdout
            deps.write_text(SESSION_DEPENDENCIES + contract)
            reverted = warm.check(request)
            assert reverted.counters.reparsed_modules == 0
            assert reverted.stdout == baseline.stdout


@pytest.mark.integration
@pytest.mark.parametrize(
    "body,expected",
    [
        ("await save()", 1),
        ("run = save\nawait run()", 1),
        ("save = Journal().commit\nawait save()", 0),
        ("keep = save", 0),
    ],
)
def test_stored_manager_method_tracks_only_the_invoked_binding(
    tmp_path: Path, body: str, expected: int
) -> None:
    request = session_project(tmp_path, SESSION_DEPENDENCIES + _CALLABLE)
    (tmp_path / "app/public.py").write_text("from app.deps import Factory as Provider, Journal")
    (tmp_path / "app/api.py").write_text(
        "from app.public import Provider, Journal\n"
        "from collections.abc import Callable, Awaitable\n"
        "async def handle(factory: Provider):\n"
        "    async with factory() as writer:\n"
        "        save: Callable[[], Awaitable[None]] = writer.commit\n"
        "        " + body.replace("\n", "\n        ") + "\n"
    )
    result = run_check_request(request)
    assert result.exit_code == expected, result.stdout
    assert [item.rule_id.value for item in result.findings] == ["TX001"] * expected
