"""Only operation contracts with evidence for both inputs can supply a receiver."""

from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.domain.evaluations import RuleVerdict
from taut.domain.facts import CallFact, ResolutionState
from taut.domain.ids import ModuleId, RuleId, SymbolId
from taut.policy.engine import PolicyEngine
from taut.policy.rules import builtin_rule_registry


def _calls(source: str) -> tuple[CallFact, ...]:
    snapshot = analyze(make_source("app/task.py", source))
    return snapshot.modules[ModuleId("app.task")].calls


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("(base / name).read_text()", "pathlib.Path.read_text"),
        ("(base / 'cache' / f'{name}.txt').write_bytes(data)", "pathlib.Path.write_bytes"),
        ("('cache' / base).open()", "pathlib.Path.open"),
        ("(base / Path('docs')).stat()", "pathlib.Path.stat"),
        ("(posix / 'docs').read_bytes()", "pathlib.PosixPath.read_bytes"),
        ("(end - start).total_seconds()", "datetime.timedelta.total_seconds"),
        ("(second - first).total_seconds()", "datetime.timedelta.total_seconds"),
        ("(start + delay).isoformat()", "datetime.datetime.isoformat"),
        ("(delay + first).strftime(pattern)", "datetime.date.strftime"),
        ("(second - delay).isoformat()", "datetime.date.isoformat"),
        ("(delay * 2).total_seconds()", "datetime.timedelta.total_seconds"),
        ("(name + 'suffix').upper()", "builtins.str.upper"),
        ("(b'prefix' + data).decode()", "builtins.bytes.decode"),
        ("(4 * name).encode()", "builtins.str.encode"),
        ("(label or '').strip()", "builtins.str.strip"),
        ("(raw or b'').decode()", "builtins.bytes.decode"),
        ("(name or 'fallback').casefold()", "builtins.str.casefold"),
        ("(opt or base).read_text()", "pathlib.Path.read_text"),
    ],
)
def test_known_operation_receivers(expression: str, expected: str) -> None:
    source = f"""from datetime import datetime, date, timedelta
from pathlib import Path, PosixPath

def run(base: Path, posix: PosixPath, name: str, data: bytes,
        first: date, second: date, start: datetime, end: datetime, delay: timedelta,
        label: str | None, raw: bytes | None, opt: Path | None, pattern):
    return {expression}
"""
    call = _calls(source)[0]
    assert call.ref.state is ResolutionState.RESOLVED
    assert call.ref.symbol == SymbolId(expected)


@pytest.mark.parametrize(
    "expression",
    [
        "(foreign / 'item').read_text()",
        "(base / foreign).read_text()",
        "(base / unknown).read_text()",
        "(unknown / base).read_text()",
        "(base / b'bytes').read_text()",
        "(base + 'item').read_text()",
        "(when - foreign).total_seconds()",
        "(when - day).total_seconds()",
        "(day + day).isoformat()",
        "(foreign + 'suffix').upper()",
        "(unknown or '').strip()",
        "(foreign or '').strip()",
        "(text or b'').strip()",
        "(text and '').strip()",
    ],
)
def test_foreign_overloads_and_partial_evidence_cannot_prove_a_receiver(expression: str) -> None:
    source = f"""from pathlib import Path
from datetime import date, datetime

class Foreign:
    def __truediv__(self, part): return self
    def __rtruediv__(self, root): return self
    def __add__(self, part): return self

def run(base: Path, foreign: Foreign, unknown, when: datetime, day: date, text: str | None):
    return {expression}
"""
    call = _calls(source)[0]
    assert call.ref.state in {ResolutionState.UNRESOLVED, ResolutionState.DYNAMIC}
    assert call.ref.symbol is None and not call.ref.candidates


def test_assignment_and_collection_flow_preserve_only_proven_operation_types() -> None:
    calls = _calls("""from pathlib import Path
def run(root: Path, files: list[str], unknown):
    item = root / files[0]
    item.read_text()
    item = root / unknown
    item.read_text()
    return [(root / file).read_bytes() for file in files]
""")
    assert [call.ref.symbol for call in calls] == [
        SymbolId("pathlib.Path.read_text"),
        None,
        SymbolId("pathlib.Path.read_bytes"),
    ]


def test_path_operators_change_async_policy_only_with_path_evidence() -> None:
    source = """from pathlib import Path
from vendor import Path as Virtual

async def run(root: Path, name: str, foreign: Virtual, optional: Path | None, unknown):
    (root / 'data' / name).read_text()
    output = root / 'output'
    output.write_bytes(b'x')
    (foreign / 'file').read_text()
    (root / foreign).read_text()
    (optional / name).read_text()
    (root / unknown).read_text()

def sync(root: Path):
    (root / 'file').read_text()
"""
    context = make_context(analyze(make_source("app/task.py", source)), roles={"job": ("app/**",)})
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    verdicts = {
        context.model.call(e.target.fact_id).location.display_line: e.verdict
        for e in result.evaluations
        if e.rule_id == RuleId("ASYNC001") and e.target.fact_id is not None
    }
    assert verdicts == {
        5: RuleVerdict.FAIL,
        7: RuleVerdict.FAIL,
        8: RuleVerdict.NOT_APPLICABLE,
        9: RuleVerdict.NOT_APPLICABLE,
        10: RuleVerdict.INDETERMINATE,
        11: RuleVerdict.NOT_APPLICABLE,
        14: RuleVerdict.NOT_APPLICABLE,
    }
    assert sorted(
        item.primary_location.display_line
        for item in result.findings
        if item.rule_id == RuleId("ASYNC001")
    ) == [5, 7]
