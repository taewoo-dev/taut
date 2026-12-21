from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from taut.loading.configuration_document import read_configuration_values
from taut.loading.errors import PolicyConfigError
from taut.review.revisions import revision


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
        cwd=root,
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    root = tmp_path / "my project"
    root.mkdir()
    _git(root, "init", "--quiet")
    (root / "app.py").write_bytes(b"old = 1\n")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    return root


def test_worktree_resolves_the_real_path_without_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with revision(tmp_path, None) as (root, name):
        assert (root, name) == (tmp_path.resolve(), "WORKTREE")
    assert tmp_path.is_dir()
    with pytest.raises(PolicyConfigError, match="Git is required"), revision(tmp_path, "HEAD"):
        pytest.fail("Missing Git should not open a snapshot")


def test_commit_is_immutable_and_removed_after_context(repo: Path) -> None:
    before = _git(repo, "rev-parse", "HEAD")
    (repo / "app.py").write_bytes(b"new = 1\n")
    _git(repo, "commit", "-qam", "next")
    (repo / "app.py").write_bytes(b"working = 1\n")
    (repo / "untracked.py").touch()
    status = _git(repo, "status", "--porcelain")

    with revision(repo, "HEAD~1") as (root, commit):
        assert commit == before
        assert root != repo
        assert list(root.iterdir()) == [root / "app.py"]
        assert (root / "app.py").read_bytes() == b"old = 1\n"
    assert not root.exists()
    assert (repo / "app.py").read_bytes() == b"working = 1\n"
    assert _git(repo, "status", "--porcelain") == status


def test_nested_project_preserves_unusual_names_and_raw_blobs(repo: Path) -> None:
    project = repo / "inside 폴더" / "nested"
    (project / ".policy").mkdir(parents=True)
    (repo / ".gitattributes").write_text("*.py export-ignore\n*.toml export-subst\n")
    unusual = "-tab\tand\nlines.py" if os.name != "nt" else "-and spaces.py"
    sources = {
        "pyproject.toml": b"version = '$Format:%H$'\n",
        ".policy/policy.toml": b"[tool.taut]\n",
        "api.pyi": b"",
        unusual: b"# line\n" * 30_000,
    }
    for name, data in sources.items():
        (project / name).write_bytes(data)
    (project / "binary.blob").write_bytes(b"\xff")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "project")
    (project / "pyproject.toml").unlink()

    with revision(project, "HEAD") as (root, commit):
        assert commit == _git(repo, "rev-parse", "HEAD")
        assert {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*")
            if path.is_file()
        } == sources
    with pytest.raises(PolicyConfigError, match="project directory"), revision(project, "HEAD~1"):
        pytest.fail("A missing subtree should not silently yield an empty snapshot")


def test_nested_project_inherits_tracked_policy_without_copying_neighbor_sources(
    repo: Path,
) -> None:
    project = repo / "packages" / "web"
    project.mkdir(parents=True)
    config = project / "pyproject.toml"
    config.write_text('[tool.taut]\nextend = "../base.toml"\n')
    (project.parent / "base.toml").write_text('[tool.taut]\nextend = "../policy.toml"\n')
    (repo / "policy.toml").write_text("[tool.taut]\nmax_lines = 60\n")
    (project / "unrelated.toml").write_text("not valid [")
    (project / "api.py").touch()
    _git(repo, "add", ".")
    oid = _git(repo, "rev-parse", "HEAD:app.py")
    _git(repo, "update-index", "--add", "--cacheinfo", "120000", oid, "unrelated.toml")
    _git(repo, "commit", "-qm", "shared policies")
    (repo / "policy.toml").write_text("[tool.taut]\nmax_lines = 1000\n")

    with revision(project, "HEAD") as (snapshot, _):
        values, _ = read_configuration_values(snapshot, None)
        assert values == {"tool": {"taut": {"max_lines": 60}}}
        assert (snapshot / "api.py").is_file()
        assert not (snapshot.parent.parent / "app.py").exists()
        assert not (snapshot.parent.parent / "unrelated.toml").exists()


@pytest.mark.parametrize("base", ["../outside.toml", "/outside.toml"])
def test_nested_config_cannot_extend_beyond_git_root(repo: Path, base: str) -> None:
    child = repo / "app"
    child.mkdir()
    (child / "pyproject.toml").write_text('[tool.taut]\nextend = "../base.toml"\n')
    (repo / "base.toml").write_text(f'[tool.taut]\nextend = "{base}"\n')
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "external policy")
    with pytest.raises(PolicyConfigError, match="beyond the Git tree"), revision(child, "HEAD"):
        pytest.fail("A tracked policy must not load files outside its snapshot")


def test_consumer_failure_keeps_original_error_and_cleans_up(repo: Path) -> None:
    with pytest.raises(OSError, match="from consumer"), revision(repo, "HEAD") as (root, _):
        raise OSError("from consumer")
    assert not root.exists()


@pytest.mark.parametrize("ref", ["", "wrong-ref", "--help", "HEAD:app.py", "bad\0ref"])
def test_invalid_reference_is_rejected(repo: Path, ref: str) -> None:
    with pytest.raises(PolicyConfigError, match="Git revision"), revision(repo, ref):
        pytest.fail("Unresolved revision was accepted")


@pytest.mark.parametrize(
    ("mode", "path", "error"),
    [
        ("120000", "link.py", "regular Git file"),
        ("120000", "config.toml", "regular Git file"),
        ("100644", "App.py", "Conflicting path"),
        ("100644", "..\\escaped.py", "Unsafe path"),
    ],
)
def test_unsafe_git_entries_cannot_overwrite_files(
    repo: Path, mode: str, path: str, error: str
) -> None:
    # Populate the index directly to represent collisions on case-insensitive hosts.
    oid = _git(repo, "rev-parse", "HEAD:app.py")
    _git(
        repo, "-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", mode, oid, path
    )
    _git(repo, "commit", "-qm", "unsafe")
    with pytest.raises(PolicyConfigError, match=error), revision(repo, "HEAD"):
        pytest.fail("Unsafe snapshot should not be exposed")
    assert not (repo.parent / "escaped.py").exists()


def test_missing_project_root_is_a_configuration_error(tmp_path: Path) -> None:
    with (
        pytest.raises(PolicyConfigError, match="Missing Git project"),
        revision(tmp_path / "gone", "HEAD"),
    ):
        pytest.fail("A missing root should not open a snapshot")


def test_non_repository_is_a_configuration_error(tmp_path: Path) -> None:
    with (
        pytest.raises(PolicyConfigError, match="Could not read Git revision"),
        revision(tmp_path, "HEAD"),
    ):
        pytest.fail("A non-repository should not open a snapshot")
