"""Strict router and database project shared by receiver regression cases."""

from __future__ import annotations

from pathlib import Path

from taut.check_service import CheckRequest
from tests.utils.config import assurance_toml

_CONFIG = """
[tool.taut]
schema_version=5
packs=["taut.backend"]
providers=["taut.python-core", "taut.sqlalchemy", "taut.fastapi"]
strict=true
include=["app/*.py"]
[tool.taut.roles]
router=["app/api.py"]
database=["app/deps.py","app/public.py"]
[tool.taut.allow]
router=["database", "router"]
database=["database"]
[tool.taut.transaction]
owner_roles=["database"]
session_providers=["app.deps.db"]
boundary_contexts=["sqlalchemy.ext.asyncio.AsyncSession.begin"]
[tool.taut.layers]
entry=["router"]
[tool.taut.code_conventions]
model_roles=["database"]
[[tool.taut.boundaries]]
name="routers-must-not-execute"
roles=["router"]
forbidden_calls=["sqlalchemy.ext.asyncio.AsyncSession.execute"]
"""
SESSION_DEPENDENCIES = """\
from typing import Annotated
from sqlalchemy.ext.asyncio import AsyncSession

async def db(session: AsyncSession):
    async with session.begin():
        pass

class History: pass
Session = Annotated[AsyncSession, "database"]
"""
_API = """\
from app.public import Db

async def handle(session: Db, stmt):
    await session.execute(stmt)
    await session.commit()
    await session.rollback()
"""


def session_project(tmp_path: Path, dependencies: str = SESSION_DEPENDENCIES) -> CheckRequest:
    (tmp_path / "pyproject.toml").write_text(
        _CONFIG + assurance_toml(pyproject=True, required=("database", "transaction"))
    )
    app = tmp_path / "app"
    app.mkdir()
    (app / "api.py").write_text(_API)
    (app / "public.py").write_text("from app.deps import Session as Db\n")
    (app / "deps.py").write_text(dependencies)
    return CheckRequest(tmp_path, output_format="json")
