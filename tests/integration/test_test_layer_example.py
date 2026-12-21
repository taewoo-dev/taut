from pathlib import Path
from shutil import copytree

import pytest

from taut.check_service import CheckRequest, ResidentCheckSession, run_check_request
from taut.cli import main
from taut.loading.config_loader import load_project_configuration
from taut.loading.errors import PolicyConfigError

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "test-layers"


@pytest.mark.integration
@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("from app.database import connect\ndef test_x(): assert connect()", "ARCH001"),
        ("def test_x(db): assert db", "TEST003"),
        (
            "import pytest\n@pytest.fixture\ndef wrapper(db): return db\n"
            "def test_x(wrapper): assert wrapper",
            "TEST003",
        ),
        (
            "def test_x(missing_fixture): assert missing_fixture",
            "Indeterminate: unresolved fixture",
        ),
    ],
)
def test_example_rejects_unit_boundary_violations(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    source: str,
    rule: str,
) -> None:
    root = tmp_path / "project"
    copytree(
        EXAMPLE,
        root,
        ignore=lambda _path, names: [n for n in names if n in {".taut_cache", "__pycache__"}],
    )
    assert main(["check", str(root), "--no-cache", "--color", "never"]) == 0
    capsys.readouterr()
    (root / "tests/unit/test_total.py").write_text(source)
    assert main(["check", str(root), "--no-cache", "--color", "never"]) != 0
    output = capsys.readouterr()
    assert rule in output.out + output.err


@pytest.mark.integration
def test_fixture_policy_changes_digest_and_rejects_unknown_roles(tmp_path: Path) -> None:
    root = tmp_path / "project"
    copytree(EXAMPLE, root)
    original = load_project_configuration(root)
    path = root / "pyproject.toml"
    text = path.read_text()
    text = text.replace('unit = ["unit"]', 'unit = ["unit", "db_fixture"]')
    path.write_text(text)
    assert load_project_configuration(root).digest() != original.digest()
    path.write_text(text.replace('unit = ["unit", "db_fixture"]', 'unit = ["unknown_role"]'))
    with pytest.raises(PolicyConfigError, match="undeclared roles"):
        load_project_configuration(root)


@pytest.mark.integration
def test_resident_rechecks_unit_when_parent_fixture_becomes_autouse(tmp_path: Path) -> None:
    root = tmp_path / "project"
    copytree(EXAMPLE, root)
    request = CheckRequest(root)
    session = ResidentCheckSession(root)
    assert session.check(request).exit_code == 0
    path = root / "tests/conftest.py"
    path.write_text(path.read_text().replace("@pytest.fixture", "@pytest.fixture(autouse=True)"))
    changed = session.check(request)
    fresh = run_check_request(request)
    assert changed.exit_code != 0
    assert b"TEST003" in changed.stdout
    assert changed.stdout == fresh.stdout


@pytest.mark.integration
def test_resident_rechecks_plugin_registration_and_fixture_edit(tmp_path: Path) -> None:
    root = tmp_path / "project"
    copytree(EXAMPLE, root)
    config = root / "pyproject.toml"
    config.write_text(
        config.read_text().replace(
            'db_fixture = ["tests/conftest.py"]',
            'db_fixture = ["tests/conftest.py", "tests/db_plugin.py"]',
        )
    )
    plugin = root / "tests/db_plugin.py"
    plugin.write_text("import pytest\n@pytest.fixture(autouse=True)\ndef resource(): return 1\n")
    request = CheckRequest(root)
    session = ResidentCheckSession(root)
    assert session.check(request).exit_code == 0
    conftest = root / "tests/conftest.py"
    conftest.write_text(conftest.read_text() + '\npytest_plugins = "tests.db_plugin"\n')
    registered = session.check(request)
    assert registered.exit_code == 1
    assert b"TEST003" in registered.stdout
    assert registered.stdout == run_check_request(request).stdout
    plugin.write_text(plugin.read_text().replace("autouse=True", "autouse=False"))
    changed = session.check(request)
    assert changed.exit_code == 0
    assert changed.stdout == run_check_request(request).stdout
