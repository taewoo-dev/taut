from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from tests.utils.config import assurance_toml
from tests.utils.git import commit as _commit
from tests.utils.git import git as _git

from taut.cli import main
from taut.domain.location import ConfigPath
from taut.review.command import review
from taut.review.output import render_review

_BASE = """[tool.taut]
schema_version = 5
providers = ["taut.python-core"]
include = ["app/*.py"]
max_lines = 100
[tool.taut.roles]
logic = ["app/*.py"]
[tool.taut.allow]
logic = ["logic"]
""" + assurance_toml(pyproject=True)
_CLEAN = "def task():\n    return 1\n"
_BAD = "def task():\n    import math\n    return math.pi\n"


def _project(root: Path) -> Path:
    (root / "app").mkdir(parents=True)
    (root / "pyproject.toml").write_text(_BASE)
    source = root / "app/service.py"
    source.write_text(_CLEAN)
    return source


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    _git(tmp_path, "init", "-q")
    return tmp_path


def test_new_findings_with_grouped_locations_and_stable_json(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _project(repo)
    base = _commit(repo)
    source.write_text(_BAD.replace("    return", "    import sys\n    return"))
    args = ["review", str(repo), "--base", "HEAD", "--format", "json"]
    assert main(args) == 1
    data = capsys.readouterr().out
    assert main(args) == 1
    assert capsys.readouterr().out == data
    assert json.loads(data)["base"] == base
    result = review(repo, "HEAD")
    new = result.members[0].introduced
    assert len(new) == 1
    assert new[0].rule == "IMPORT001"
    assert new[0].symbol == "app.service.task"
    assert [item.line for item in new[0].locations] == [2, 3]
    assert "+1 related" in render_review(result, markdown=True)
    assert main(["review", str(repo), "--base", base]) == 1
    assert "New active findings (2)" in capsys.readouterr().out
    assert not (repo / ".taut_cache").exists()


def test_moved_lines_are_not_new_but_an_extra_occurrence_is(repo: Path) -> None:
    source = _project(repo)
    source.write_text(_BAD)
    _commit(repo)
    source.write_text("\n\n" + _BAD)
    assert review(repo, "HEAD").exit_code == 0
    assert review(repo, "HEAD", fail_all=True).exit_code == 1
    source.write_text(_BAD.replace("    return", "    import math\n    return"))
    findings = review(repo, "HEAD").members[0].introduced
    assert len(findings) == 1 and len(findings[0].locations) == 1
    source.write_text(_CLEAN)
    fixed = review(repo, "HEAD").members[0]
    assert fixed.exit_code == 0 and len(fixed.resolved) == 1


def test_three_runs_separate_policy_relaxation_from_code_fix(repo: Path) -> None:
    source = _project(repo)
    _commit(repo)
    source.write_text("# extra\n" * 101)
    config = repo / "pyproject.toml"
    config.write_text(_BASE.replace("100", "200"))
    after = _commit(repo)
    source.write_text("syntax error!")
    result = review(repo, "HEAD^", "HEAD")
    assert result.head == after and result.exit_code == 1
    change = result.members[0]
    assert change.policy_changes == [
        {"field": "max_lines", "before": "100", "after": "200", "impact": "weakened"}
    ]
    assert change.head_with_base_policy and change.head_with_base_policy.enforced == 1
    assert change.head.enforced == 0 and not change.introduced and not change.resolved
    assert change.policy_hidden[0].rule == "SIZE001"
    assert "Hidden or downgraded" in render_review(result, markdown=False)
    assert source.read_text() == "syntax error!"
    assert review(repo, "HEAD").exit_code == 2


def test_policy_tightening_and_no_hit_relaxation(repo: Path) -> None:
    source = _project(repo)
    _commit(repo)
    cfg = repo / "pyproject.toml"
    cfg.write_text(_BASE.replace("100", "200"))
    assert review(repo, "HEAD").exit_code == 0
    assert review(repo, "HEAD", fail_on_weakening=True).exit_code == 1
    cfg.write_text(_BASE.replace("100", "10"))
    source.write_text("# extra\n" * 11)
    member = review(repo, "HEAD").members[0]
    assert member.policy_added and member.introduced and not member.policy_hidden


def test_size_advises_growth_not_shrinking_existing_debt(repo: Path) -> None:
    source = _project(repo)
    source.write_text("# line\n" * 110)
    _commit(repo)
    source.write_text("# line\n" * 105)
    assert review(repo, "HEAD").exit_code == 0
    source.write_text("# line\n" * 120)
    assert review(repo, "HEAD").exit_code == 1


def test_loss_of_scope_is_not_deletion(repo: Path) -> None:
    _project(repo)
    (repo / "app/keep.py").write_text(_CLEAN)
    delete = repo / "app/deleted.py"
    delete.write_text(_CLEAN)
    _commit(repo)
    delete.unlink()
    (repo / "pyproject.toml").write_text(
        _BASE
        + """
[[tool.taut.exclusions]]
patterns=["app/service.py"]
reason="Moved to another project."
"""
    )
    result = review(repo, "HEAD")
    assert result.exit_code == 1
    assert result.members[0].scope.lost == ["app/service.py"]
    assert result.members[0].scope.deleted == ["app/deleted.py"]
    assert "Lost coverage" in render_review(result, markdown=True)


def test_include_growth_does_not_hide_failures(repo: Path) -> None:
    _project(repo)
    _commit(repo)
    (repo / "extra.py").write_text("x=5\n")
    result = review(repo, "HEAD")
    assert result.exit_code == 2
    assert result.members[0].scope.new_outside_scope == ["extra.py"]
    assert "SOURCE_UNACCOUNTED" in render_review(result, markdown=False)


def test_dependency_and_function_growth_are_advisory(repo: Path) -> None:
    source = _project(repo)
    _commit(repo)
    (repo / "app/helper.py").write_text(_CLEAN)
    source.write_text("from app.helper import task\n\ndef run():\n" + "    if task(): pass\n" * 10)
    result = review(repo, "HEAD")
    member = result.members[0]
    assert member.complexity[0]["branches"] == 10
    assert member.dependencies[0].after == 1
    assert member.exit_code == 0
    text = render_review(result, markdown=True)
    assert "Function growth" in text and "logic -> logic" in text


def test_explicit_absolute_configuration_for_both_trees(repo: Path) -> None:
    source = _project(repo)
    (repo / "pyproject.toml").unlink()
    _commit(repo)
    cfg = repo / "untracked.toml"
    cfg.write_text(_BASE)
    source.write_text(_BAD)
    result = review(repo, "HEAD", config=ConfigPath(str(cfg.resolve())))
    assert result.fixed_config and result.members[0].introduced
    assert "external configuration" in render_review(result, markdown=True)


def test_workspace_add_and_remove(repo: Path) -> None:
    cfg = repo / "pyproject.toml"
    cfg.write_text('[tool.taut.workspace]\nmembers=["old"]\n')
    _project(repo / "old")
    _commit(repo)
    (repo / "old").rename(repo / "new")
    cfg.write_text('[tool.taut.workspace]\nmembers=["new"]\n')
    result = review(repo, "HEAD")
    assert result.exit_code == 1 and result.removed_members == ["old"]
    assert result.members[0].member == "new" and result.members[0].base is None
    assert "Removed workspace member" in render_review(result, markdown=False)
    _project(repo / "extra")
    with pytest.raises(ValueError, match="Unlisted"):
        review(repo, "HEAD")


def test_invalid_revision_and_incomplete_base(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _project(repo)
    source.write_text("syntax error!")
    _commit(repo)
    source.write_text(_CLEAN)
    assert main(["review", str(repo), "--base", "HEAD", "--format", "markdown"]) == 2
    assert "Base analysis incomplete" in capsys.readouterr().out
    for args in (["--base", "absent"], ["--base", "HEAD", "--config", "untracked.toml"]):
        assert main(["review", str(repo), *args, "--format=json"]) == 2
        assert json.loads(capsys.readouterr().out)["error"]
    assert main(["review", str(repo), "--base", "HEAD", "--config", "foo.ini"]) == 2
    assert ".toml" in capsys.readouterr().err


def test_new_ignore_does_not_count_as_resolved(repo: Path) -> None:
    source = _project(repo)
    source.write_text(_BAD)
    policy = repo / "pyproject.toml"
    policy.write_text(_BASE + "\n[tool.taut.assurance]\nmax_inline_ignores=1\n")
    _commit(repo)
    source.write_text(_BAD.replace("import math", "import math  # taut: ignore[IMPORT001]"))
    report = review(repo, "HEAD", fail_on_weakening=True)
    assert report.exit_code == 1
    member = report.members[0]
    assert not member.resolved and not member.introduced
    assert member.newly_ignored[0].rule == "IMPORT001"
    assert "New suppressions" in render_review(report, markdown=True)


def test_downgrade_does_not_count_as_resolved(repo: Path) -> None:
    source = _project(repo)
    source.write_text(_BAD)
    _commit(repo)
    (repo / "pyproject.toml").write_text(_BASE + '\n[tool.taut.rules]\nIMPORT001="advisory"\n')
    change = review(repo, "HEAD").members[0]
    assert change.head.exit_code == 0 and change.exit_code == 1
    assert not change.resolved
    assert change.policy_hidden[0].level == "enforced"
    assert change.policy_added[0].level == "advisory"


def test_role_added_for_new_path_is_not_a_policy_escape(repo: Path) -> None:
    _project(repo)
    policy = repo / "pyproject.toml"
    policy.write_text(_BASE.replace('logic = ["app/*.py"]', 'logic = ["app/service.py"]'))
    _commit(repo)
    (repo / "app/new.py").write_text(_CLEAN)
    policy.write_text(
        _BASE.replace(
            'logic = ["app/*.py"]', 'logic = ["app/service.py"]\nother = ["app/new.py"]'
        ).replace('logic = ["logic"]', 'logic = ["logic"]\nother = ["other"]')
    )
    change = review(repo, "HEAD").members[0]
    assert change.head_with_base_policy and change.head_with_base_policy.exit_code == 2
    assert change.head.exit_code == 0
    assert not change.policy_hidden
    assert change.exit_code == 0
    assert review(repo, "HEAD", fail_on_weakening=True).exit_code == 0


def test_graph_and_existing_groups_are_available_in_pr_summary(repo: Path) -> None:
    source = _project(repo)
    source.write_text(_BAD)
    _commit(repo)
    (repo / "app/helper.py").write_text(_CLEAN)
    source.write_text("from app.helper import task as my_task\n" + _BAD)
    result = review(repo, "HEAD", fail_all=True)
    assert result.members[0].existing[0].locations[0].line == 3
    md = render_review(result, markdown=True)
    assert "Existing active findings" in md
    assert "flowchart LR" in md and "0 → 1" in md


def test_json_does_not_claim_an_excluded_regression_is_fixed(repo: Path) -> None:
    source = _project(repo)
    source.write_text(_BAD)
    (repo / "app/other.py").write_text(_CLEAN)
    _commit(repo)
    (repo / "pyproject.toml").write_text(
        _BASE
        + """
[[tool.taut.exclusions]]
patterns=["app/service.py"]
reason="Another scope."
"""
    )
    member = review(repo, "HEAD").members[0]
    assert member.exit_code == 1
    assert member.policy_hidden[0].rule == "IMPORT001"
    assert not member.resolved


def _project_with_excluded_directory(repo: Path) -> Path:
    source = _project(repo)
    source.write_text(_BAD)
    (repo / "app/other.py").write_text(_CLEAN)
    (repo / "legacy").mkdir()
    (repo / "legacy/old.py").write_text(_CLEAN)
    (repo / "pyproject.toml").write_text(
        _BASE
        + """
[[tool.taut.exclusions]]
patterns=["legacy/*.py"]
reason="Maintained separately."
"""
    )
    _commit(repo)
    return source


@pytest.mark.parametrize("header", ["", "# moved during refactor\n\n"])
def test_move_to_existing_exclusion_is_not_a_fix(repo: Path, header: str) -> None:
    source = _project_with_excluded_directory(repo)
    source.rename(repo / "legacy/moved.py")
    (repo / "legacy/moved.py").write_text(header + _BAD)
    result = review(repo, "HEAD")
    assert result.exit_code == 1
    member = result.members[0]
    assert not member.resolved and not member.scope.deleted
    assert member.scope.lost == ["app/service.py"]
    assert member.scope.moved_outside == {"app/service.py": "legacy/moved.py"}
    assert "app/service.py -> legacy/moved.py" in render_review(result, markdown=True)


def test_unrelated_new_exclusion_is_not_a_move(repo: Path) -> None:
    source = _project_with_excluded_directory(repo)
    source.unlink()
    (repo / "legacy/new.py").write_text("def other(): return 4")
    result = review(repo, "HEAD")
    assert result.exit_code == 0
    member = result.members[0]
    assert member.scope.deleted == ["app/service.py"] and not member.scope.lost
    assert member.retired[0].rule == "IMPORT001"
    assert not member.resolved


def test_new_unowned_workspace_file_does_not_silently_escape_review(repo: Path) -> None:
    (repo / "pyproject.toml").write_text('[tool.taut.workspace]\nmembers=["core"]\n')
    source = _project(repo / "core")
    source.write_text(_BAD)
    (repo / "core/app/other.py").write_text(_CLEAN)
    (repo / "core_tools").mkdir()
    (repo / "core_tools/old.py").write_text(_CLEAN)
    _commit(repo)
    assert review(repo, "HEAD").exit_code == 0
    source.rename(repo / "core_tools/moved.py")
    (repo / "core/app/other.py").write_text(_BAD)
    result = review(repo, "HEAD")
    assert result.exit_code == 2
    assert result.new_unowned == ["core_tools/moved.py"]
    assert result.members[0].introduced[0].path == "app/other.py"
    assert result.members[0].retired[0].path == "app/service.py"
    assert not result.members[0].resolved
    summary = render_review(result, markdown=True)
    assert "outside workspace members" in summary
    assert "core_tools/moved.py" in summary and "IMPORT001" in summary


def test_review_counts_locations_before_truncating_groups(repo: Path) -> None:
    source = _project(repo)
    _commit(repo)
    source.write_text("".join(_BAD.replace("task", f"task_{i}") for i in range(13)))
    (repo / "app/extra.py").write_text(_BAD + _BAD.replace("task", "more"))
    result = review(repo, "HEAD")
    assert result.exit_code == 1
    summary = render_review(result, markdown=False)
    assert "IMPORT001 — 15 findings in 2 files" in summary
    assert "3 more entries in --format json" in summary
    assert len(result.members[0].introduced) == 15


def test_stale_include_is_incomplete_even_if_no_violations_are_reported(repo: Path) -> None:
    _project(repo)
    _commit(repo)
    (repo / "app").rename(repo / "new_app")
    result = review(repo, "HEAD")
    assert result.exit_code == 2
    assert result.members[0].head.analyzed == 0
    assert result.members[0].head.issues["NO_SOURCES"] == 1
    assert result.members[0].scope.new_outside_scope == ["new_app/service.py"]
    assert not result.members[0].resolved


def test_failed_baseline_cannot_prove_fixes_in_another_module(repo: Path) -> None:
    source = _project(repo)
    source.write_text(_BAD)
    broken = repo / "app/broken.py"
    broken.write_text("def incomplete(")
    _commit(repo)
    source.write_text(_CLEAN)
    broken.write_text(_CLEAN)
    member = review(repo, "HEAD").members[0]
    assert member.base and member.base.enforced == 1
    assert member.head.exit_code == 0 and member.exit_code == 2
    assert not member.resolved


def _transaction_project(repo: Path) -> Path:
    source = _project(repo)
    (repo / "pyproject.toml").write_text(
        _BASE.replace('providers = ["taut.python-core"]', "")
        .replace('logic = ["logic"]', 'logic = ["logic"]\nowner=[]')
        .replace('transaction = "absent"', 'transaction = "required"')
        .replace('logic = ["app/*.py"]', 'logic = ["app/service.py"]\nowner=["app/owner.py"]')
        + """
[tool.taut.transaction]
owner_roles=["owner"]
session_providers=["db.session"]
"""
    )
    (repo / "app/owner.py").write_text(
        "import db\nasync def run():\n"
        "    async with db.session() as tx:\n        await tx.commit()\n"
    )
    source.write_text(
        "from sqlalchemy.ext.asyncio import AsyncSession\n"
        "async def task(tx: AsyncSession, proxy):\n    await tx.rollback()\n"
    )
    _commit(repo)
    return source


@pytest.mark.parametrize("replacement", ["proxy.rollback()", "proxy.tx().rollback()"])
def test_weaker_call_evidence_is_not_a_fix(repo: Path, replacement: str) -> None:
    source = _transaction_project(repo)
    source.write_text(source.read_text().replace("tx.rollback()", replacement))
    result = review(repo, "HEAD")
    member = result.members[0]
    assert member.base and member.base.enforced == 1
    assert member.head.exit_code == 0 and result.exit_code == 1
    assert member.reasons == ["Reduced call evidence for previous findings"]
    assert not member.resolved and not member.retired
    assert member.unverified[0].rule == "TX001"
    assert "Unverified removals" in render_review(result, markdown=True)
    assert review(repo, "HEAD", fail_on_weakening=True).exit_code == 1


def test_resolved_non_transaction_call_and_other_owners_do_not_block(repo: Path) -> None:
    source = _transaction_project(repo)
    source.write_text(
        source.read_text().replace("tx.rollback()", "tx.close()")
        + "async def other(proxy):\n    await proxy.rollback()\n"
    )
    member = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert member.exit_code == 0 and member.resolved[0].rule == "TX001"
    assert not member.unverified


def test_function_rename_is_not_a_fix(repo: Path) -> None:
    source = _project(repo)
    source.write_text(_BAD)
    _commit(repo)
    source.write_text(_BAD.replace("task", "moved"))
    member = review(repo, "HEAD").members[0]
    assert not member.resolved and member.retired[0].symbol == "app.service.task"
    assert member.introduced[0].symbol == "app.service.moved"


def test_mixed_boundary_and_alias_changes(repo: Path) -> None:
    source = _project(repo)
    policy = (
        _BASE
        + """
[[tool.taut.boundaries]]
name = "access"
roles = ["logic"]
forbidden_calls = ["lib.execute", "lib.drop", "old.run"]
"""
    )
    cfg = repo / "pyproject.toml"
    cfg.write_text(policy)
    source.write_text("import lib\ndef task():\n    lib.execute()\n")
    _commit(repo)
    source.write_text("from lib import execute as undo\ndef task():\n    undo()\n")
    same = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert same.exit_code == 0 and same.existing[0].rule == "BOUNDARY001"
    assert not same.resolved and not same.introduced
    cfg.write_text(policy.replace("old.run", "new.run"))
    assert review(repo, "HEAD").exit_code == 0
    change = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert change.exit_code == 1 and change.policy_changes[0]["weakening"] == "partial"
    source.write_text("import lib\ndef task():\n    lib.drop()\n")
    assert review(repo, "HEAD").members[0].introduced[0].rule == "BOUNDARY001"


def test_known_unrelated_method_named_rollback_is_not_evidence_loss(repo: Path) -> None:
    source = _transaction_project(repo)
    source.write_text(
        "class History:\n    async def rollback(self): pass\n"
        "async def task(proxy: History):\n    await proxy.rollback()\n"
    )
    member = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert member.exit_code == 0 and not member.unverified
    assert member.resolved[0].rule == "TX001"


@pytest.mark.parametrize("change", ["rename", "move", "new-role"])
def test_proxy_cannot_erase_a_call_by_moving_its_owner(repo: Path, change: str) -> None:
    source = _transaction_project(repo)
    code = source.read_text().replace("task", "moved").replace("tx.rollback", "proxy.tx().rollback")
    if change == "move":
        source.write_text("value = 1\n")
        source = repo / "app/owner.py"
        code = source.read_text() + code
    elif change == "new-role":
        source.unlink()
        source = repo / "app/replacement.py"
        config = repo / "pyproject.toml"
        config.write_text(config.read_text().replace("app/service.py", "app/replacement.py"))
    source.write_text(code)
    member = review(repo, "HEAD").members[0]
    assert member.exit_code == 1 and member.head.exit_code == 0
    assert [g.rule for g in member.unverified] == ["TX001"]
    assert not member.resolved and not member.retired
    if change == "new-role":
        assert member.head_with_base_policy and member.head_with_base_policy.exit_code == 2


@pytest.mark.parametrize("change", ["role", "zone"])
@pytest.mark.parametrize("proxy", [False, True], ids=["clean-policy-only", "proxy"])
def test_existing_scope_changes_cannot_hide_weaker_evidence(
    repo: Path, change: str, proxy: bool
) -> None:
    source = _transaction_project(repo)
    config = repo / "pyproject.toml"
    (repo / "app/keep.py").write_text(_CLEAN)
    baseline = config.read_text().replace('["app/service.py"]', '["app/service.py", "app/keep.py"]')
    config.write_text(baseline)
    if not proxy:
        source.write_text(source.read_text().replace("tx.rollback()", "tx.close()"))
    _commit(repo)
    if proxy:
        source.write_text(source.read_text().replace("tx.rollback()", "proxy.rollback()"))
    if change == "role":
        config.write_text(
            baseline.replace('["app/service.py", "app/keep.py"]', '["app/keep.py"]').replace(
                '["app/owner.py"]', '["app/owner.py", "app/service.py"]'
            )
        )
    else:
        config.write_text(
            baseline.replace('tests = "absent"', 'tests = "required"')
            + '\n[tool.taut.zones]\ntest = ["app/service.py"]\n'
        )
    member = review(repo, "HEAD").members[0]
    assert member.exit_code == int(proxy) and member.head.exit_code == 0
    assert not member.resolved and not member.retired
    assert [g.rule for g in member.unverified] == (["TX001"] if proxy else [])
    assert any(row["field"].startswith(f"coverage.{change}s.") for row in member.policy_changes)
    assert review(repo, "HEAD", fail_on_weakening=True).exit_code == 1


def test_deleted_function_does_not_own_old_or_unrelated_proxy_calls(repo: Path) -> None:
    source = _transaction_project(repo)
    old = "async def other(proxy): await proxy.rollback()\n"
    source.write_text(source.read_text() + old)
    _commit(repo)
    source.write_text(old + "async def cleanup(proxy): await proxy.close()\n")
    member = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert member.exit_code == 0 and not member.unverified
    assert [g.rule for g in member.retired] == ["TX001"]


def test_new_transaction_boundary_without_findings_is_a_strict_relaxation(repo: Path) -> None:
    source = _transaction_project(repo)
    source.write_text("def atomic(fn): return fn\n")
    _commit(repo)
    with (repo / "pyproject.toml").open("a") as config:
        config.write('boundary_decorators = ["app.service.atomic"]\n')
    assert review(repo, "HEAD").exit_code == 0
    member = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert member.exit_code == 1 and not member.policy_hidden
    assert member.policy_changes == [
        {
            "field": "transaction.boundary_decorators",
            "before": "[]",
            "after": "app.service.atomic",
            "impact": "weakened",
        }
    ]


def test_new_fixture_tree_is_distinct_from_relaxing_an_existing_test_root(repo: Path) -> None:
    _project(repo)
    cfg = repo / "pyproject.toml"
    cfg.write_text(_BASE.replace("max_lines = 100", 'max_lines = 100\nsource_roots = ["app"]'))
    _commit(repo)
    child = repo / "plugin/checks"
    child.mkdir(parents=True)
    (child / "conftest.py").write_text("import pytest\n@pytest.fixture\ndef thing(): return 1\n")
    head = (
        _BASE.replace('["taut.python-core"]', '["taut.python-core", "taut.pytest"]')
        .replace(
            'include = ["app/*.py"]',
            'include = ["app/*.py", "plugin/**/*.py"]\nsource_roots = ["app", "plugin"]',
        )
        .replace('logic = ["app/*.py"]', 'logic = ["app/*.py"]\nfixtures = ["plugin/checks/*.py"]')
        .replace('logic = ["logic"]', 'logic = ["logic"]\nfixtures = ["fixtures"]')
        .replace('tests = "absent"', 'tests = "required"')
        + '\n[tool.taut.zones]\ntest = ["plugin/checks/**"]\n'
        '[tool.taut.code_conventions]\ntest_root_paths = ["tests", "plugin/checks"]\n'
    )
    cfg.write_text(head)
    member = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert member.exit_code == 0 and member.scope.added == ["plugin/checks/conftest.py"]
    cfg.write_text(head.replace('"plugin/checks"]', '"plugin/checks", "app/extra"]'))
    strict = review(repo, "HEAD", fail_on_weakening=True).members[0]
    assert strict.exit_code == 1 and strict.reasons == ["Policy weakened or new suppression"]
