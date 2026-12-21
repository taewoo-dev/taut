from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.utils.config import assurance_toml

from taut.check_service import CheckRequest, ResidentCheckSession, run_check_request


@pytest.mark.integration
def test_blocking_explanation_follows_same_effect_edits_and_cold_results(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.taut]\nschema_version = 5\nproviders = ["taut.python-core"]\n'
        'source_roots = ["."]\n[tool.taut.roles]\nservice = ["app/*.py"]\n'
        '[tool.taut.allow]\nservice = ["service"]\n' + assurance_toml(pyproject=True)
    )
    app = tmp_path / "app"
    app.mkdir()
    (app / "api.py").write_text(
        "from app.factory import build\nasync def run(value): return build(value)"
    )
    (app / "factory.py").write_text(
        "from app.loader import load\ndef build(value): return value or load()"
    )
    loader = app / "loader.py"
    request = CheckRequest(tmp_path, output_format="json")
    fingerprints: set[str] = set()
    with ResidentCheckSession(tmp_path) as session:
        for source, leaf, line in [
            ("import time\ndef load(): time.sleep(1)", "time.sleep", 2),
            ("def load(): return open('data')", "builtins.open", 1),
            ("\n\n\ndef load(): return open('data')", "builtins.open", 4),
            ("import time\ndef load(): time.sleep(1)", "time.sleep", 2),
        ]:
            loader.write_text(source)
            warm = session.check(request)
            assert warm.stdout == run_check_request(request).stdout
            assert warm.exit_code == 1, warm.stdout
            (diagnostic,) = [
                item
                for item in json.loads(warm.stdout)["diagnostics"]
                if item["rule_id"] == "ASYNC001"
            ]
            assert diagnostic["message"] == (
                f"app.factory.build may reach blocking I/O through app.loader.load -> {leaf}."
            )
            assert diagnostic["evidence"][-1] == {
                "key": "call_chain",
                "value": ["app.factory.build", "app.loader.load", leaf],
            }
            site = diagnostic["related_locations"][-1]["location"]
            assert site["path"] == "app/loader.py"
            assert site["start"]["line"] + 1 == line
            fingerprints.add(diagnostic["fingerprint"])
    assert len(fingerprints) == 1
