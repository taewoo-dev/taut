from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from scripts import check_conventions as conventions

from taut import __version__
from taut.analysis.python.identity import PYTHON_AST_IDENTITY
from taut.policy.packs import PythonCoreProvider, builtin_backend_pack
from taut.policy.rules import builtin_rule_registry


@pytest.mark.contract
def test_builtin_decision_versions_follow_the_running_source() -> None:
    manifest = Path(__file__).resolve().parents[2] / "pyproject.toml"
    version = tomllib.loads(manifest.read_text())["project"]["version"]
    assert __version__ == builtin_backend_pack().version == version
    assert PythonCoreProvider().version == PYTHON_AST_IDENTITY.version


@pytest.mark.contract
def test_repository_conventions_are_currently_satisfied() -> None:
    conventions.main()


@pytest.mark.contract
def test_every_builtin_rule_fixture_exists() -> None:
    root = Path(__file__).resolve().parents[2]
    registry = builtin_rule_registry()

    for definition in registry.definitions.values():
        for relative in (*definition.compliant_fixtures, *definition.violation_fixtures):
            assert (root / relative).exists(), f"missing fixture: {relative}"


@pytest.mark.contract
def test_engine_convention_forbids_local_imports_even_with_policy_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "src" / "example"
    root.mkdir(parents=True)
    monkeypatch.setattr(conventions, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(conventions, "SOURCE_ROOT", root)
    path = root / "entry.py"
    policy = tmp_path / "pyproject.toml"
    policy.write_text("[tool.taut]\n")
    path.write_text("def start():\n    import example.engine\n")
    assert conventions.check_local_imports((path,))
    policy.write_text(
        '[[tool.taut.approvals]]\nrule="IMPORT001"\nsymbol="example.entry.start"\n'
        'target="example.engine"\nzones=["prod"]\nreason="local engine"\n'
    )
    assert conventions.check_local_imports((path,))
    for source in [
        "def other():\n    import example.engine\n",
        "def start():\n    import example.other\n",
        "def start():\n    import example.engine, os\n",
        "def start():\n    def inner():\n        import example.engine\n",
        "class C:\n    def start(self):\n        import example.engine\n",
    ]:
        path.write_text(source)
        assert conventions.check_local_imports((path,))
