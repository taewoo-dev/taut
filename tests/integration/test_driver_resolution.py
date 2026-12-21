"""Verify real check behavior when the configured session provider changes its driver."""

from __future__ import annotations

from pathlib import Path

from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.check_service import ResidentCheckSession, run_check_request
from taut.domain.ids import ModuleId


def test_context_manager_driver_edit_removes_and_restores_synchronous_effect(
    tmp_path: Path,
) -> None:
    request = session_project(tmp_path)
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        pyproject.read_text().replace(
            'session_providers=["app.deps.db"]', 'session_providers=["app.deps.open_db"]'
        )
    )
    api = tmp_path / "app/api.py"
    api.write_text(
        "from app.deps import open_db\n"
        "async def handle(stmt):\n"
        "    with open_db() as conn:\n"
        "        conn.execute(stmt).fetchone()\n"
        "        conn.commit()\n"
    )
    deps = tmp_path / "app/deps.py"
    with ResidentCheckSession(tmp_path) as session:
        for driver in ("Connection[Row]", "Journal", "Connection[Row]"):
            deps.write_text(
                SESSION_DEPENDENCIES
                + "\nfrom contextlib import AbstractContextManager\n"
                + "from psycopg import Connection\n"
                + "class Journal:\n"
                + "    def execute(self, stmt): return self\n"
                + "    def fetchone(self): pass\n"
                + "    def commit(self): pass\n"
                + f"def open_db() -> AbstractContextManager[{driver}]: ...\n"
            )
            result = session.check(request)
            assert result.stdout == run_check_request(request).stdout
            assert session.last_snapshot is not None
            calls = session.last_snapshot.modules[ModuleId("app.api")].calls
            names = {str(call.ref.symbol) for call in calls}
            assert "sqlalchemy.ext.asyncio.AsyncSession.execute" not in names
            if driver == "Journal":
                assert [f.rule_id.value for f in result.findings] == ["SESSION001"]
                assert "app.deps.Journal.execute" in names
                continue
            assert {"psycopg.Connection.execute", "psycopg.Cursor.fetchone"} <= names
            assert result.exit_code == 1
            assert sorted(f.rule_id.value for f in result.findings) == [
                "ASYNC001",
                "ASYNC001",
                "SESSION001",
                "TX001",
            ]


def test_concrete_session_provider_retains_transaction_and_boundary_checks(tmp_path: Path) -> None:
    request = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text(
        "from app.deps import db\n"
        "async def route(stmt):\n"
        "    async with db() as session:\n"
        "        await session.commit()\n"
        "        await session.execute(stmt)\n"
    )
    with ResidentCheckSession(tmp_path) as session:
        for annotation in ("Session", "object", "AsyncSession"):
            (tmp_path / "app/deps.py").write_text(
                "from sqlalchemy.ext.asyncio import AsyncSession\n"
                "Session = AsyncSession\n"
                f"def db() -> {annotation}: return AsyncSession()\n"
            )
            result = session.check(request)
            assert result.stdout == run_check_request(request).stdout
            rules = [f.rule_id.value for f in result.findings]
            if annotation == "object":
                assert rules == ["SESSION001"]
            else:
                assert sorted(rules) == ["BOUNDARY001", "SESSION001", "TX001"]


def test_sync_cursor_execution_checks_direct_stored_and_managed_paths(tmp_path: Path) -> None:
    request = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text(
        "from psycopg import Connection, AsyncConnection\n"
        "async def route(conn: Connection[Row], other: AsyncConnection[Row], stmt):\n"
        "    conn.cursor().execute(stmt)\n"
        "    cur = conn.cursor()\n"
        "    cur.executemany(stmt, [])\n"
        "    with conn.cursor() as cur:\n"
        "        cur.execute(stmt)\n"
        "    await other.cursor().execute(stmt)\n"
        "    async with other.cursor() as cur:\n"
        "        await cur.executemany(stmt, [])\n"
    )
    result = run_check_request(request)
    hits = sorted((f.rule_id.value, f.primary_location.display_line) for f in result.findings)
    assert hits == [("ASYNC001", 3), ("ASYNC001", 5), ("ASYNC001", 7)]


def test_imported_concrete_driver_respects_context_entry_mode(tmp_path: Path) -> None:
    request = session_project(tmp_path)
    (tmp_path / "app/public.py").write_text("from psycopg import Connection as Driver\n")
    (tmp_path / "app/deps.py").write_text(
        "from app.public import Driver\n"
        "from psycopg import AsyncConnection\n"
        "def db() -> Driver: ...\n"
        "def other() -> AsyncConnection[Row]: ...\n"
    )
    (tmp_path / "app/api.py").write_text(
        "from app.deps import db, other\n"
        "async def route():\n"
        "    with db() as x: x.commit()\n"
        "    async with other() as y: await y.commit()\n"
        "    async with db() as bad: await bad.commit()\n"
        "    with other() as wrong: wrong.commit()\n"
    )
    result = run_check_request(request)
    hits = sorted(
        (f.rule_id.value, f.primary_location.display_line)
        for f in result.findings
        if f.rule_id.value != "SESSION001"
    )
    assert hits == [("ASYNC001", 3), ("TX001", 3), ("TX001", 4)]
