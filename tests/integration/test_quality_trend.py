"""Exercise history, opt-in gates and incomplete measurements through the public CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.utils.config import assurance_toml
from tests.utils.git import commit, git

from taut.cli import main
from taut.review.command import review
from taut.review.growth import GrowthPolicy
from taut.review.revisions import monthly_commits
from taut.review.trend import trend

_POLICY = """[tool.taut]
schema_version = 5
providers = ["taut.python-core"]
include = ["app/*.py"]
max_lines = 300
[tool.taut.roles]
logic = ["app/*.py"]
[tool.taut.allow]
logic = ["logic"]
""" + assurance_toml(pyproject=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q")
    (tmp_path / "app").mkdir()
    (tmp_path / "pyproject.toml").write_text(_POLICY)
    (tmp_path / "app/a.py").write_text("def task(): return 1\n")
    return tmp_path


def _function(branches: int) -> str:
    return "def task(x):\n" + "    if x: return 1\n" * branches + "    return 0\n"


def test_complexity_increase_is_opt_in_and_stable_debt_is_allowed(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = repo / "app/a.py"
    source.write_text(_function(10))
    commit(repo)
    args = ["review", str(repo), "--base", "HEAD", "--fail-on-complexity"]
    assert main(args) == 0
    source.write_text(_function(11))
    assert main(args[:-1]) == 0
    assert main([*args, "--format", "markdown"]) == 1
    assert "Function complexity increased" in capsys.readouterr().out
    source.write_text(_function(9))
    assert main(args) == 0


def test_fan_out_is_per_module_even_when_role_totals_do_not_change(repo: Path) -> None:
    for name in ("b", "c", "d"):
        (repo / f"app/{name}.py").write_text("value = 1\n")
    a, b = repo / "app/a.py", repo / "app/b.py"
    a.write_text("import app.c\n")
    b.write_text("import app.d\n")
    commit(repo)
    a.write_text("import app.c\nimport app.d\nimport app.d\n")
    b.write_text("value = 2\n")
    policy = GrowthPolicy(max_fan_out=1)
    result = review(repo, "HEAD", growth_policy=policy)
    assert result.exit_code == 1 and not result.members[0].dependencies
    (growth,) = result.members[0].fan_out_growth
    assert (growth.path, growth.before, growth.after, growth.added) == (
        "app/a.py",
        1,
        2,
        ["app/d.py"],
    )
    assert review(repo, "HEAD", growth_policy=GrowthPolicy(max_fan_out=2)).exit_code == 0
    commit(repo)
    assert review(repo, "HEAD", growth_policy=policy).exit_code == 0


def test_missing_target_blocks_without_a_previous_finding_or_net_loss(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = repo / "app/a.py"
    calls = "    db.get(1)\n    db.get(2)\n    proxy.get(3)\n    proxy.get(4)\n"
    source.write_text("def read(db: dict, proxy):\n" + calls)
    commit(repo)
    source.write_text("def read(db, proxy: dict):\n" + calls)
    assert review(repo, "HEAD").exit_code == 0
    args = ["review", str(repo), "--base", "HEAD", "--fail-on-resolution-loss"]
    assert main([*args, "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    (member,) = data["members"]
    assert not member["introduced"] and not member["unverified"]
    assert member["base"]["unresolved_calls"] == member["head"]["unresolved_calls"]
    (loss,) = member["resolution_losses"]
    assert (loss["call"], loss["count"], loss["example_line"]) == ("db.get", 2, 2)
    source.write_text("def read(proxy):\n    proxy.get(3)\n")
    assert main(args) == 0


def test_monthly_sampling_uses_utc_first_parent_and_preserves_worktree(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def checkpoint(day: str, branches: int) -> str:
        monkeypatch.setenv("GIT_COMMITTER_DATE", day)
        (repo / "app/a.py").write_text(_function(branches))
        return commit(repo)

    a = checkpoint("2025-03-01T08:00:00+09:00", 8)
    checkpoint("2025-03-02T08:00:00+09:00", 9)
    b = checkpoint("2025-03-03T08:00:00+09:00", 10)
    c = checkpoint("2025-07-01T10:00:00+09:00", 11)
    assert monthly_commits(repo, 3) == [("2025-02", a), ("2025-03", b), ("2025-07", c)]
    (repo / "app/a.py").write_text(_function(12))
    status = git(repo, "status", "--porcelain")
    samples = trend(repo, months=2, worktree=True)
    assert [s.revision for s in samples] == [b, c, "WORKTREE"]
    assert [s.members[0].complexity.excess_branches for s in samples] == [1, 2, 3]
    assert all(not s.incomplete for s in samples)
    assert git(repo, "status", "--porcelain") == status
    assert not (repo / ".taut_cache").exists()


def test_policy_and_scope_drift_are_visible_in_history(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo / "app/lost.py").write_text("def bad():\n    import sys\n")
    a = commit(repo)
    (repo / "pyproject.toml").write_text(
        _POLICY.replace(
            'include = ["app/*.py"]', 'include = ["app/a.py"]\nexclude = ["app/lost.py"]'
        ).replace("schema_version = 5", "schema_version = 5\nstrict = false")
    )
    b = commit(repo)
    args = ["trend", str(repo), "--ref", a, "--ref", b]
    assert main([*args, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["kind"] == "trend"
    first, second = [s["members"][0] for s in report["samples"]]
    assert first["findings_by_rule"]["IMPORT001"] == 1
    assert second["policy_changed"] and second["lost_sources"] == ["app/lost.py"]
    assert main(args) == 0
    assert "policy changed, sources lost 1" in capsys.readouterr().out


def test_history_preserves_incomplete_observations_and_does_not_bridge_gaps(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo)
    (repo / "pyproject.toml").write_text(_POLICY.replace("300", "299"))
    args = ["trend", str(repo), "--ref", "HEAD", "--ref", "missing", "--worktree"]
    assert main([*args, "--format", "json"]) == 2
    a, gap, b = json.loads(capsys.readouterr().out)["samples"]
    assert not a["incomplete"] and gap["incomplete"] and not b["incomplete"]
    assert not gap["members"] and "missing" in gap["error"]
    assert not b["members"][0]["policy_changed"]
    (repo / "app/a.py").write_text("def broken(:\n")
    assert main(["trend", str(repo), "--ref", "HEAD", "--worktree"]) == 2
    assert "incomplete" in capsys.readouterr().out


@pytest.mark.parametrize(
    "args", [["trend", "--months", "0"], ["review", "--base", "HEAD", "--max-fan-out", "-1"]]
)
def test_invalid_parameters_fail_closed(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*args, "--format", "json"]) == 2
    assert json.loads(capsys.readouterr().out)["exit_code"] == 2


def test_workspace_tracks_removed_members_and_preserves_results_for_unowned_files(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = repo / "core"
    project.mkdir()
    (repo / "app").rename(project / "app")
    (project / "pyproject.toml").write_text(_POLICY)
    config = repo / "pyproject.toml"
    config.write_text('[tool.taut.workspace]\nmembers=["core"]\n')
    commit(repo)
    project.rename(repo / "api")
    config.write_text('[tool.taut.workspace]\nmembers=["api"]\n')
    (repo / "outside.py").write_text("pass\n")
    samples = trend(repo, refs=["HEAD"], worktree=True)
    assert samples[1].members[0].member == "api"
    assert samples[1].removed_members == ["core"]
    assert samples[1].unowned == ["outside.py"] and samples[1].incomplete
    assert main(["trend", str(repo), "--months", "1", "--worktree"]) == 2
    text = capsys.readouterr().out
    assert "removed project core" in text and "unowned Python files" in text


def test_limits_include_new_files_and_report_all_reasons(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo)
    (repo / "app/service.py").write_text("import app.a\n" + _function(10))
    args = [
        "review",
        str(repo),
        "--base",
        "HEAD",
        "--max-fan-out",
        "0",
        "--fail-on-complexity",
        "--format",
        "json",
    ]
    assert main(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert len(report["members"][0]["reasons"]) == 2
    assert report["growth_policy"]["max_fan_out"] == 0


def test_shallow_history_requires_explicit_refs(
    repo: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    commit(repo)
    shallow = tmp_path_factory.mktemp("shallow")
    git(repo, "clone", "--depth=1", repo.as_uri(), str(shallow))
    with pytest.raises(ValueError, match="full clone"):
        monthly_commits(shallow, 2)
    assert not trend(shallow, refs=["HEAD"])[0].incomplete
