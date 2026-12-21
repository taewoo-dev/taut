"""End-to-end contracts for actionable uncertainty and review growth."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from tests.utils.git import commit, git
from tests.utils.session_project import SESSION_DEPENDENCIES, session_project

from taut.check_service import ResidentCheckSession, run_check_request
from taut.cli import main
from taut.review.command import review
from taut.review.growth import GrowthPolicy
from taut.review.output import render_review
from taut.review.trend import trend


def test_untyped_receiver_is_review_only_and_does_not_disclose_arguments(tmp_path: Path) -> None:
    req = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text(
        "async def route(session, proxy):\n"
        "    await session.commit()\n"
        "    await proxy.lookup('private-key').rollback()\n"
    )
    result = run_check_request(req)
    assert result.coverage is not None
    data = json.loads(result.stdout)
    assert result.exit_code == 0 and not data["diagnostics"]
    assert data["coverage"]["indeterminate"] == 0
    assert data["coverage"]["analysis"]["lexical_only_calls"] == 2
    first, second = data["coverage"]["call_risks"]
    assert first == {
        "path": "app/api.py",
        "rule_id": "TX001",
        "line": 2,
        "column": 11,
        "role": "router",
        "owner": "app.api.route",
        "state": "lexical",
        "evidence": "operation",
        "reason": "unverified_transaction_receiver",
        "call": "session.commit",
        "candidates": [],
    }
    assert second["call"] == "<expression>.rollback"
    assert b"private-key" not in result.stdout
    text = run_check_request(replace(req, output_format="text", verbose=True)).stdout
    assert b"app/api.py:2:11 TX001 session.commit" in text
    assert b"Verify the receiver type" in text and b"private-key" not in text


def test_skip_known_lookalikes_inactive_regions_and_owner(tmp_path: Path) -> None:
    req = session_project(tmp_path, SESSION_DEPENDENCIES + "\ndef save(obj): obj.commit()\n")
    (tmp_path / "app/api.py").write_text(
        "from typing import TYPE_CHECKING\n"
        "class Journal:\n"
        "    def rollback(self): pass\n"
        "def f(obj, log: Journal):\n"
        "    class Local:\n"
        "        def commit(self): pass\n"
        "    Local().commit()\n"
        "    log.rollback()\n"
        "    obj.commit('file')\n"
        "    obj.rollback(**options)\n"
        "    obj.get()\n"
        "    obj.execute()\n"
        "    if TYPE_CHECKING: obj.commit()\n"
    )
    result = run_check_request(req)
    assert result.coverage is not None
    assert result.exit_code == 0
    assert result.coverage.call_risks == ()


def test_operation_hint_follows_effective_zone(tmp_path: Path) -> None:
    req = session_project(tmp_path)
    with (tmp_path / "pyproject.toml").open("a") as stream:
        stream.write('\n[tool.taut.rule_zones]\nTX001=["test"]\n')
    (tmp_path / "app/api.py").write_text("def f(obj): obj.rollback()\n")
    result = run_check_request(req)
    assert result.coverage is not None
    assert result.exit_code == 0
    assert not result.coverage.call_risks


def test_module_gaps_list_exact_calls_even_alongside_a_violation(tmp_path: Path) -> None:
    req = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text(
        "from app.public import Db\n"
        "class Journal: pass\n"
        "async def f(db: Db, log: Journal, x: Journal | Db):\n"
        "    await db.execute('a')\n"
        "    await log.execute('b')\n"
        "    await x.execute('c')\n"
        "    await x.execute('d')\n"
    )
    result = run_check_request(req)
    assert result.coverage is not None
    data = json.loads(result.stdout)
    assert [d["rule_id"] for d in data["diagnostics"]] == ["BOUNDARY001"]
    assert [(r.line, r.call) for r in result.coverage.call_risks] == [
        (6, "x.execute"),
        (7, "x.execute"),
    ]
    assert all(
        r.evidence == "rule_gap"
        and r.rule_id == "BOUNDARY001"
        and r.state == "ambiguous"
        and "sqlalchemy.ext.asyncio.AsyncSession.execute" in r.candidates
        for r in result.coverage.call_risks
    )


def test_cycle_with_a_possible_blocking_target_updates_unchanged_callers(tmp_path: Path) -> None:
    req = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text("from app.public import middle\nasync def f(): middle()\n")
    (tmp_path / "app/public.py").write_text(
        "if flag:\n"
        "    from app.deps import slow as pick\n"
        "else:\n"
        "    from app.deps import fast as pick\n"
        "def inner():\n"
        "    if again: middle()\n"
        "    pick()\n"
        "def middle(): inner()\n"
    )
    with ResidentCheckSession(tmp_path) as runner:
        for body in ("pass", "time.sleep(1)", "pass"):
            (tmp_path / "app/deps.py").write_text(
                SESSION_DEPENDENCIES + f"\nimport time\ndef fast(): pass\ndef slow(): {body}\n"
            )
            result = runner.check(req)
            assert result.coverage is not None
            assert result.stdout == run_check_request(req).stdout
            if body == "pass":
                assert result.exit_code == 0 and not result.coverage.call_risks
                continue
            assert result.exit_code == 2 and not result.counters.full_policy_rerun
            (risk,) = result.coverage.call_risks
            assert (risk.rule_id, risk.call, risk.reason) == (
                "ASYNC001",
                "middle",
                "uncertain_effect",
            )
            assert risk.state == "resolved" and risk.evidence == "rule_gap"


def test_review_and_trend_preserve_multiplicity_but_ignore_line_shifts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(tmp_path, "init", "-q")
    session_project(tmp_path)
    api = tmp_path / "app/api.py"
    api.write_text("def f(obj):\n    obj.commit()\n")
    commit(tmp_path)
    api.write_text("\n\ndef f(obj):\n    obj.commit()\n")
    gate = GrowthPolicy(fail_on_new_call_risks=True)
    shifted = review(tmp_path, "HEAD", growth_policy=gate)
    assert shifted.exit_code == 0 and not shifted.members[0].new_call_risks
    with api.open("a") as stream:
        stream.write("    obj.commit()\n")
    report = review(tmp_path, "HEAD")
    assert report.exit_code == 0
    assert "app/api.py:5:5 TX001 obj.commit" in render_review(report, markdown=False)
    args = [
        "review",
        str(tmp_path),
        "--base",
        "HEAD",
        "--fail-on-new-call-risks",
        "--format",
        "json",
    ]
    assert main(args) == 1
    data = json.loads(capsys.readouterr().out)
    (member,) = data["members"]
    assert member["base"]["lexical_only_calls"] + 1 == member["head"]["lexical_only_calls"]
    assert member["head"]["call_risks_by_rule"] == {"TX001": 2}
    assert [r["line"] for r in member["new_call_risks"]] == [5]
    samples = trend(tmp_path, refs=["HEAD"], worktree=True)
    assert [s.members[0].summary.call_risks_by_rule for s in samples] == [
        {"TX001": 1},
        {"TX001": 2},
    ]


def test_approved_wrapper_stops_propagation_but_unapproved_peer_remains_uncertain(
    tmp_path: Path,
) -> None:
    req = session_project(tmp_path, SESSION_DEPENDENCIES + "\ndef other(seconds): pass\n")
    with (tmp_path / "pyproject.toml").open("a") as stream:
        stream.write(
            '\n[[tool.taut.effects]]\nsymbol="app.api.safe"\n'
            'effects=["io.blocking"]\naccess="approved_wrapper"\n'
        )
    (tmp_path / "app/api.py").write_text(
        "if flag:\n"
        "    from time import sleep as pick\n"
        "else:\n"
        "    from app.deps import other as pick\n"
        "def safe(): pick(1)\n"
        "def unknown(): pick(1)\n"
        "def parent(): safe()\n"
        "async def entry():\n"
        "    safe()\n"
        "    parent()\n"
        "    unknown()\n"
    )
    result = run_check_request(req)
    assert result.coverage is not None
    assert result.exit_code == 2 and not result.findings
    assert [(r.rule_id, r.call) for r in result.coverage.call_risks] == [("ASYNC001", "unknown")]


def test_long_review_queue_remains_complete_in_json(tmp_path: Path) -> None:
    req = session_project(tmp_path)
    (tmp_path / "app/api.py").write_text("def f(obj):\n" + "    obj.rollback()\n" * 15)
    data = json.loads(run_check_request(req).stdout)
    assert [r["line"] for r in data["coverage"]["call_risks"]] == list(range(2, 17))
    text = run_check_request(replace(req, output_format="text", verbose=True)).stdout
    assert text.count(b"TX001 obj.rollback") == 12
    assert b"3 more in --format json" in text
