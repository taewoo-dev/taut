"""A callee can affect a caller even when only the callee imports the caller."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.utils.config import assurance_toml

from taut.check_service import CheckRequest, ResidentCheckSession, run_check_request
from taut.domain.ids import ModuleId


@pytest.mark.integration
@pytest.mark.parametrize(
    "caller,implementation,blocking_exit",
    [
        (
            "class Service:\n    def route(self): pass\n    async def call(self): self.route()\n",
            "from app.base import Service\nclass Child(Service):\n",
            2,
        ),
        (
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    from app.child import Child\n"
            'async def run(x: "Child"): x.route()\n',
            "class Child:\n",
            1,
        ),
    ],
    ids=["subclass-override", "type-only-import"],
)
def test_body_edit_invalidates_calls_without_a_runtime_import(
    tmp_path: Path, caller: str, implementation: str, blocking_exit: int
) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.taut]\nschema_version = 5\nproviders = ["taut.python-core"]\n'
        'source_roots = ["."]\n[tool.taut.roles]\nservice = ["app/*.py"]\n'
        '[tool.taut.allow]\nservice = ["service"]\n' + assurance_toml(pyproject=True)
    )
    app = tmp_path / "app"
    app.mkdir()
    (app / "base.py").write_text(caller)
    request = CheckRequest(tmp_path, output_format="json")
    with ResidentCheckSession(tmp_path) as session:
        for index, body in enumerate(("pass", "time.sleep(1)", "pass", "time.sleep(2)")):
            (app / "child.py").write_text(
                "import time\n" + implementation + f"    def route(self): {body}\n"
            )
            warm = session.check(request)
            assert warm.stdout == run_check_request(request).stdout
            assert warm.exit_code == (0 if body == "pass" else blocking_exit)
            assert session.last_snapshot is not None
            project = session.last_snapshot.project
            assert ModuleId("app.child") not in project.imports[ModuleId("app.base")]
            if index:
                assert warm.counters.reparsed_modules == 1
            if body != "pass":
                result = json.loads(warm.stdout)
                (hit,) = result["diagnostics"] or result["coverage"]["call_risks"]
                assert hit["rule_id"] == "ASYNC001"
