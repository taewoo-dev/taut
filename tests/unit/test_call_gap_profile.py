from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from scripts.profile_call_gaps import main, profile_rows
from tests.utils.config import assurance_toml


def _rows(root: Path, source: str) -> list[list[object]]:
    (root / "private.py").write_text(source)
    rows: list[list[object]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            assert node.end_lineno is not None
            rows.append(
                [
                    "private.py",
                    node.lineno,
                    node.col_offset + 1,
                    "hidden",
                    "unresolved",
                    "company.secret",
                    ["candidate"],
                    "hidden_scope",
                    node.end_lineno - 1,
                    node.end_col_offset,
                ]
            )
    return rows


def test_full_spans_separate_calls_with_shared_starts_and_utf8_offsets(tmp_path: Path) -> None:
    rows = _rows(tmp_path, "한글 = (factory().open(\n    1\n).send())\n")
    assert len({tuple(row[1:3]) for row in rows}) == 1
    data = profile_rows(tmp_path, reversed(rows))
    assert data["by_syntax"] == {"named_call": 1, "call_result_method": 2}
    assert data["unmatched"] == 0
    assert data["calls"] == data["gaps"] == 3
    rendered = json.dumps(data)
    for name in ("private.py", "company", "candidate", "hidden", "factory", str(tmp_path)):
        assert name not in rendered


def test_states_and_syntax_are_independent_partitions(tmp_path: Path) -> None:
    rows = _rows(
        tmp_path, "x.send()\na.b.send()\ntable[key]()\n(f if cond else g)()\nready()\nok()"
    )
    states = ["lexical", "conditional", "dynamic", "ambiguous", "unresolved", "resolved"]
    for row, state in zip(rows, states, strict=True):
        row[4] = state
    data = profile_rows(tmp_path, rows)
    assert data["calls"] == 6
    assert data["gaps"] == 5
    assert data["by_state"] == dict.fromkeys(states[:-1], 1)
    assert data["by_state_and_syntax"] == {
        "lexical": {"other_receiver": 1},
        "conditional": {"attribute_chain": 1},
        "dynamic": {"subscript": 1},
        "ambiguous": {"expression_callee": 1},
        "unresolved": {"named_call": 1},
    }


def test_receiver_evidence_stays_within_its_lexical_scope(tmp_path: Path) -> None:
    rows = _rows(
        tmp_path,
        """
async def outer(x, changed):
    x.send()
    changed = unknown
    changed.send()
    with ctx as token:
        token.send()
    for item in seq:
        item.send()
    (await create()).send()
    def nested():
        x = other
        x.send()
        token.send()
""",
    )
    assert profile_rows(tmp_path, rows)["by_syntax"] == {
        "parameter_receiver": 1,
        "mixed_receiver": 1,
        "with_receiver": 1,
        "iteration_receiver": 1,
        "awaited_call_result": 1,
        "named_call": 1,
        "assignment_receiver": 1,
        "other_receiver": 1,
    }


def test_stale_sites_or_unsafe_paths_remain_counted_without_guessing(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (row,) = _rows(root, "hidden()")
    (tmp_path / "outside.py").write_text("hidden()")
    (root / "link.py").symlink_to(tmp_path / "outside.py")
    (root / "broken.py").write_text("def (")
    missing = ["missing.py", "broken.py", "link.py", "../outside.py"]
    rows = [[p, *row[1:]] for p in missing] + [[*row[:-1], 99]]
    data = profile_rows(root, rows)
    assert data["by_syntax"] == {"unmatched": 5}
    assert data["gaps"] == data["unmatched"] == 5


def test_arbitrary_state_cannot_become_output_key(tmp_path: Path) -> None:
    (row,) = _rows(tmp_path, "hidden()")
    row[4] = "sensitive_value"
    with pytest.raises(ValueError, match="resolution state"):
        profile_rows(tmp_path, [row])


def _project(root: Path) -> Path:
    (root / "app").mkdir()
    config = root / "private.toml"
    config.write_text(
        '[tool.taut]\nschema_version = 5\nproviders = ["taut.python-core"]\n'
        '[tool.taut.roles]\nservice = ["app/*.py"]\n'
        '[tool.taut.allow]\nservice = ["service"]\n'
        '[tool.taut.rules]\nIMPORT001 = "enforced"\n' + assurance_toml(pyproject=True)
    )
    (root / "app/private.py").write_text("def run(secret):\n    import math\n    secret.send()")
    return config


def test_cli_reports_violations_separately_from_incomplete_analysis(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _project(tmp_path)
    args = [str(tmp_path), "--config", str(config)]
    assert main(args) == 0
    raw = capsys.readouterr().out
    assert "private" not in raw and "secret" not in raw
    data = json.loads(raw)
    assert data["complete"] and data["check_exit"] == 1
    assert data["by_state_and_syntax"] == {"lexical": {"parameter_receiver": 1}}
    (tmp_path / "app/broken.py").write_text("def (")
    assert main(args) == 2
    incomplete = json.loads(capsys.readouterr().out)
    assert incomplete["complete"] is False and incomplete["check_exit"] == 2
    assert incomplete["gaps"] == 1


def test_invalid_config_has_no_source_or_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _project(tmp_path)
    config.write_text("private invalid input")
    assert main([str(tmp_path), "--config", str(config)]) == 2
    result = capsys.readouterr()
    assert not result.err
    assert str(tmp_path) not in result.out and "private" not in result.out
    assert json.loads(result.out)["complete"] is False
