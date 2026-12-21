"""Check call identity across access paths, cross-module edits and cache reuse."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.cache.store import CacheStore
from taut.check_service import ResidentCheckSession, run_check_request

_FLOWS = {
    "optional-early-return": """async def handle(s: Optional[T]):
    if s is None: return
    await s.rollback()""",
    "optional-container": """async def handle(ss: list[T] | None):
    if ss is not None:
        await ss[0].rollback()""",
    "container-alias": """Clients = list[T]
async def handle(ss: Clients):
    await ss[0].rollback()""",
    "typed-alias": """Clients: TypeAlias = list[T]
async def handle(ss: Clients):
    await ss[0].rollback()""",
    "sequence-alias": """type Clients = Sequence[T]
async def handle(ss: Clients):
    await ss[0].rollback()""",
    "tuple-last": """async def handle(ss: tuple[Other, T]):
    await ss[-1].rollback()""",
    "list-literal": """async def handle(s: T):
    sessions = [s]
    await sessions[0].rollback()""",
    "list-nested": """async def handle(rows: list[list[T]]):
    for row in rows:
        for s in row:
            await s.rollback()""",
    "mapping-item": """async def handle(ss: dict[str,T]):
    for key, item in ss.items():
        await item.rollback()""",
    "mapping-values": """async def handle(ss: dict[str,T]):
    for item in ss.values():
        await item.rollback()""",
    "mapping-keys": """async def handle(ss: dict[T,Other]):
    for item in ss:
        await item.rollback()""",
    "async-iterator": """async def handle(ss: AsyncIterator[T]):
    async for item in ss:
        await item.rollback()""",
    "stored-field": """class A:
    def __init__(self, s: T):
        self.undo = s.rollback
    async def handle(self):
        await self.undo()""",
    "method-return": """class A:
    def get(self, s: T) -> T: return s
    async def handle(self, s: T):
        await self.get(s).rollback()""",
    "awaited-return": """async def fetch(s: T) -> T:
    return s
async def handle(s: T):
    copy = await fetch(s)
    await copy.rollback()""",
    "guarded-assert": """async def handle(s: T | None):
    assert s is not None
    await s.rollback()""",
}


@pytest.mark.parametrize("kind", ["Db", "Other"])
@pytest.mark.parametrize("flow", _FLOWS)
def test_additional_receiver_paths(tmp_path: Path, kind: str, flow: str) -> None:
    request = session_project(
        tmp_path,
        SESSION_DEPENDENCIES.replace(
            "class History: pass", "class History:\n    async def rollback(self): pass"
        ),
    )
    source = (
        "from typing import Optional, Sequence, AsyncIterator, TypeAlias\n"
        "from app.public import Db\nfrom app.deps import History as Other\n"
        f"T = {kind}\n" + _FLOWS[flow] + "\n"
    )
    compile(source, "app/api.py", "exec")
    (tmp_path / "app/api.py").write_text(source)
    result = run_check_request(request)
    assert result.report and result.report.assurance.complete
    assert result.exit_code == int(kind == "Db"), result.stdout
    assert not result.report.coverage.indeterminate
    assert [d.rule_id.value for d in result.report.diagnostics] == (
        ["TX001"] if kind == "Db" else []
    )


@pytest.mark.parametrize("awaited", [True, False])
@pytest.mark.parametrize("copy", [True, False])
def test_return_contract_cache_relinks_callers(tmp_path: Path, awaited: bool, copy: bool) -> None:
    request = session_project(tmp_path)
    path = tmp_path / "app" / "deps.py"
    prefix = "async " if awaited else ""
    contract = (
        SESSION_DEPENDENCIES + f"\n{prefix}def forward(item: Session) -> Session: return item\n"
    )
    path.write_text(contract)
    (tmp_path / "app/public.py").write_text("from app.deps import forward as expose\n")
    call = "(await expose(s))" if awaited else "expose(s)"
    body = f"value = {call}\n    await value.rollback()" if copy else f"await {call}.rollback()"
    (tmp_path / "app/api.py").write_text(
        f"from app.public import expose\nasync def handle(s):\n    {body}\n"
    )
    with CacheStore(tmp_path / ".cache") as cache:
        with ResidentCheckSession(tmp_path, cache) as cold:
            initial = cold.check(request)
        assert initial.exit_code == 1 and [f.rule_id.value for f in initial.findings] == ["TX001"]
        with ResidentCheckSession(tmp_path, cache) as warm:
            assert warm.check(request).stdout == initial.stdout
            path.write_text(contract.replace("-> Session", "-> History"))
            changed = warm.check(request)
            assert changed.exit_code == 0 and changed.stdout == run_check_request(request).stdout
            assert changed.counters.reparsed_modules == 1
            path.write_text(contract)
            assert warm.check(request).stdout == initial.stdout


@pytest.mark.parametrize(
    "body",
    [
        "await s.rollback()",
        "fn = s.rollback\n    await fn()",
    ],
)
def test_mixed_receivers_never_claim_success(tmp_path: Path, body: str) -> None:
    request = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text(
        "from app.public import Db\nfrom app.deps import History\n"
        f"async def handle(s: Db | History):\n    {body}\n"
    )
    result = run_check_request(request)
    assert result.exit_code == 2 and result.coverage and result.coverage.indeterminate
    assert not result.findings


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("items = [s]\n    items[0] = other\n    await items[0].rollback()", 0),
        ("items = [other]\n    items[0] = s\n    await items[0].rollback()", 1),
        ("items = [s]\n    alias = items\n    alias[0] = other\n    await items[0].rollback()", 0),
        ("items = []\n    items.append(s)\n    await items[0].rollback()", 1),
        ("items = [s]\n    if flag: items[0] = other\n    await items[0].rollback()", 2),
        ("items = [s, other]\n    await items[1].rollback()", 0),
        ("items = [s, other]\n    await items[idx].rollback()", 2),
        ("items = [s]\n    items = [other]\n    await items[0].rollback()", 0),
        ("items = [other]\n    items.append(s)\n    await items[-1].rollback()", 1),
    ],
)
def test_lists_follow_replacement_and_mutation(tmp_path: Path, source: str, expected: int) -> None:
    request = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text(
        "from app.public import Db\nfrom app.deps import History\n"
        f"async def handle(s: Db, other: History, flag, idx):\n    {source}\n"
    )
    report = run_check_request(request)
    assert report.exit_code == expected, report.stdout
    assert report.coverage and bool(report.coverage.indeterminate) == (expected == 2)
    assert [f.rule_id.value for f in report.findings] == (["TX001"] if expected == 1 else [])
