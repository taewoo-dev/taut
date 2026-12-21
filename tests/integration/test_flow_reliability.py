"""Keep transaction ownership and call boundaries invariant across receiver spelling."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from tests.utils.git import commit, git
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.check_service import CheckRequest, ResidentCheckSession
from taut.domain.ids import ModuleId, SymbolId
from taut.review.command import review

pytestmark = pytest.mark.integration

# The router source is identical in each pair. Only the type re-exported as Db
# changes. The control really implements the operations, so an unresolved call
# or matching a method name without its owner cannot pass as a correct decision.
_JOURNAL = """
class Journal:
    async def rollback(self): pass
    async def commit(self): pass
    async def execute(self, stmt): pass
"""
_FLOWS = {
    "direct": """async def handle(s: Db{params}):
    await s.{method}({args})""",
    "local-alias": """async def handle(s: Db{params}):
    copy = s
    await copy.{method}({args})""",
    "optional-guard": """async def handle(s: Db | None{params}):
    if s is not None:
        await s.{method}({args})""",
    "typed-return": """def forward(x: Db) -> Db:
    return x

async def handle(s: Db{params}):
    await forward(s).{method}({args})""",
    "list-element": """async def handle(sessions: list[Db]{params}):
    await sessions[0].{method}({args})""",
    "for-element": """async def handle(sessions: list[Db]{params}):
    for s in sessions:
        await s.{method}({args})""",
    "list-comprehension": """async def handle(sessions: list[Db]{params}):
    return [await s.{method}({args}) for s in sessions]""",
    "instance-field": """class Handler:
    def __init__(self, s: Db):
        self.s = s
    async def handle(self{params}):
        await self.s.{method}({args})""",
    "instance-list-element": """class Handler:
    def __init__(self, sessions: list[Db]):
        self.sessions = sessions
    async def handle(self{params}):
        await self.sessions[0].{method}({args})""",
    "bound-method": """async def handle(s: Db{params}):
    action = s.{method}
    await action({args})""",
    "closure": """async def handle(s: Db{params}):
    async def inner():
        await s.{method}({args})
    await inner()""",
}
_RULES = {"rollback": "TX001", "commit": "TX001", "execute": "BOUNDARY001"}


def _setup(root: Path, session: bool) -> CheckRequest:
    request = session_project(root, SESSION_DEPENDENCIES + _JOURNAL)
    if not session:
        (root / "app/public.py").write_text("from app.deps import Journal as Db\n")
    return request


def _write_router(root: Path, flow: str, method: str) -> int:
    body = _FLOWS[flow].format(
        method=method,
        params=", stmt" if method == "execute" else "",
        args="stmt" if method == "execute" else "",
    )
    code = f"from app.public import Db\n\n{body}\n"
    compile(code, "app/api.py", "exec")
    (root / "app/api.py").write_text(code)
    return next(i for i, line in enumerate(code.splitlines()) if "await " in line)


@pytest.mark.parametrize("session", [True, False], ids=["session", "journal"])
@pytest.mark.parametrize("method", tuple(_RULES))
@pytest.mark.parametrize("flow", tuple(_FLOWS))
def test_receiver_flow_preserves_operation_and_owner(
    tmp_path: Path, flow: str, method: str, session: bool
) -> None:
    request = _setup(tmp_path, session)
    line = _write_router(tmp_path, flow, method)
    with ResidentCheckSession(tmp_path) as runner:
        result = runner.check(request)
        snapshot = runner.last_snapshot
    assert result.exit_code == int(session), result.stdout
    assert result.report and result.report.assurance.complete
    assert result.coverage and not result.coverage.indeterminate
    assert result.report.analysis_coverage.calls.unresolved == 0
    assert snapshot is not None
    owner = "sqlalchemy.ext.asyncio.AsyncSession" if session else "app.deps.Journal"
    targets = [
        call.ref.symbol
        for call in snapshot.modules[ModuleId("app.api")].calls
        if call.location.start_line == line
    ]
    assert targets.count(SymbolId(f"{owner}.{method}")) == 1
    if not session:
        assert not result.report.diagnostics
        return
    (diagnostic,) = result.report.diagnostics
    assert diagnostic.rule_id.value == _RULES[method]
    assert diagnostic.primary_location.path.value == "app/api.py"
    assert diagnostic.primary_location.start_line == line
    evidence = {item.key: item.value for item in diagnostic.evidence}
    if method == "execute":
        assert evidence["forbidden_pattern"] == "sqlalchemy.ext.asyncio.AsyncSession.execute"
    else:
        assert evidence["effect"] == f"tx.{method}"


@pytest.mark.parametrize("session", [True, False], ids=["session", "journal"])
@pytest.mark.parametrize("method", tuple(_RULES))
def test_git_review_does_not_count_bound_method_refactor_as_a_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, session: bool
) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    git(tmp_path, "init", "-q")
    _setup(tmp_path, session)
    _write_router(tmp_path, "direct", method)
    commit(tmp_path)
    line = _write_router(tmp_path, "bound-method", method)
    commit(tmp_path)

    report = review(tmp_path, "HEAD^", "HEAD", fail_all=True, fail_on_weakening=True)
    (member,) = report.members
    assert report.exit_code == int(session), member
    assert member.base and member.base.enforced == member.head.enforced == int(session)
    for run in (member.base, member.head):
        assert run.assurance_complete and not run.indeterminate and not run.unresolved_calls
    assert not member.policy_changes and not member.policy_hidden and not member.policy_added
    assert not member.resolved and not member.introduced
    if not session:
        assert not member.existing
        return
    (group,) = member.existing
    assert (group.rule, group.symbol) == (_RULES[method], "app.api.handle")
    assert [location.line for location in group.locations] == [line + 1]
