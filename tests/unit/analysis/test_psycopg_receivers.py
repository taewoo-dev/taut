from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.domain.facts import ResolutionState, SymbolRef
from taut.domain.ids import ModuleId, SymbolId
from taut.policy.engine import PolicyEngine
from taut.policy.rules import builtin_rule_registry

_EXECUTE = SymbolId("psycopg.Connection.execute")


def _calls(source: str) -> list[SymbolRef]:
    snapshot = analyze(make_source("app/repo.py", source))
    assert not snapshot.issues
    return [call.ref for call in snapshot.modules[ModuleId("app.repo")].calls]


@pytest.mark.parametrize(
    "origin",
    [
        "psycopg.Connection",
        "psycopg.AsyncConnection",
        "psycopg.Cursor",
        "psycopg.AsyncCursor",
        "psycopg.connection.Connection",
        "psycopg.connection_async.AsyncConnection",
    ],
)
def test_psycopg_receiver_keeps_qualified_origin_and_method_alias(origin: str) -> None:
    module, _, owner = origin.rpartition(".")
    prefix = "await " if owner.startswith("Async") else ""
    (call,) = _calls(f"""
from {module} import {owner} as DB
async def fetch(db: "DB[dict[str, object]]"):
    client = db
    query = client.execute
    return {prefix}query("SELECT 1")
""")
    assert call.state is ResolutionState.RESOLVED
    assert call.symbol == SymbolId(f"{origin}.execute")


@pytest.mark.parametrize("alias", ["Db = pg.Connection[Row]", "type Db = pg.Connection['Row']"])
def test_generic_alias_preserves_nullable_flow(alias: str) -> None:
    possible, confirmed = _calls(f"""
import psycopg as pg
{alias}
def fetch(db: Db | None):
    db.execute(sql)
    if db is not None:
        db.execute(sql)
""")
    assert possible.state is ResolutionState.CONDITIONAL
    assert possible.candidates == (_EXECUTE,)
    assert confirmed.symbol == _EXECUTE


@pytest.mark.parametrize(
    "declaration",
    [
        "from psycopg import *",
        "from vendor import Connection",
        "from psycopg import Connection\nclass Connection: pass",
        "from psycopg import Connection\nConnection = other",
        "if flag:\n    from psycopg import Connection",
        "from psycopg import Connection\nif flag: Connection = other",
    ],
)
def test_opaque_or_shadowed_generic_is_not_psycopg(declaration: str) -> None:
    (ref,) = _calls(f"{declaration}\ndef f(db: Connection[Row]): db.execute(sql)")
    assert ref.symbol == SymbolId("app.repo.f.db.execute")
    assert not ref.candidates


@pytest.mark.parametrize(
    "annotation",
    [
        "Box[Connection[Row]]",
        "Connection[Row, Row]",
        "Connection[*Rows]",
        "Connection[...]",
        "Connection['[']",
        "Connection[factory()]",
        "Connection[1 + 2]",
    ],
)
def test_unsupported_generic_arguments_do_not_confirm_a_receiver(annotation: str) -> None:
    calls = _calls(f"from psycopg import Connection\ndef f(db: {annotation}): db.execute(sql)")
    assert calls[-1].symbol == SymbolId("app.repo.f.db.execute")
    assert not calls[-1].candidates


def test_only_confirmed_driver_call_reaches_the_configured_boundary() -> None:
    snapshot = analyze(
        make_source(
            "app/repo.py",
            """
import psycopg as pg
Connection = pg.Connection
def f(db: Connection[Row], queue):
    alias = db
    alias.execute(sql)
    alias = queue
    alias.execute()
""",
        )
    )
    context = make_context(
        snapshot,
        roles={"repo": ("app/repo.py",)},
        allowed_imports={"repo": frozenset({"repo"})},
        import_boundaries=(("driver", frozenset({"repo"}), (), (_EXECUTE.value,)),),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    (finding,) = [
        finding
        for evaluation in result.evaluations
        for finding in evaluation.findings
        if finding.message_key == "boundary.forbidden_call"
    ]
    assert {e.key: e.value for e in finding.evidence}["forbidden_pattern"] == _EXECUTE.value
