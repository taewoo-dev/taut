from __future__ import annotations

import pytest
from tests.utils.builders import analyze, make_context, make_source

from taut.domain.evaluations import RuleVerdict
from taut.domain.ids import RuleId
from taut.policy.engine import PolicyEngine
from taut.policy.rule import RuleEvaluation
from taut.policy.rules import builtin_rule_registry

_RULE = RuleId("BOUNDARY001")


def _evaluate(
    source: str, patterns: tuple[str, ...] = ("lib.*",), *, imports: tuple[str, ...] = ()
) -> RuleEvaluation:
    snapshot = analyze(make_source("app/route.py", source))
    context = make_context(
        snapshot,
        roles={"route": ("app/route.py",)},
        allowed_imports={"route": frozenset({"route"})},
        import_boundaries=(("access", frozenset({"route"}), imports, patterns),),
    )
    result = PolicyEngine(builtin_rule_registry()).run(context)
    assert not result.engine_issues
    (evaluation,) = [item for item in result.evaluations if item.rule_id == _RULE]
    gaps = tuple(gap.reason for gap in result.coverage.gaps if gap.rule_id == _RULE)
    assert gaps == evaluation.coverage_gaps
    return evaluation


@pytest.mark.parametrize("pattern", ["lib.*", "lib.r?n", "lib.[rs]un", "lib.run"])
def test_resolved_import_uses_the_configured_pattern(pattern: str) -> None:
    result = _evaluate("from lib import run as start\nstart()", (pattern,))
    assert result.verdict is RuleVerdict.FAIL
    (finding,) = result.findings
    assert finding.message_key == "boundary.forbidden_call"
    assert {e.key: e.value for e in finding.evidence}["forbidden_pattern"] == pattern
    assert not result.coverage_gaps


def test_overlapping_patterns_do_not_duplicate_a_call() -> None:
    result = _evaluate("import lib\nlib.run()", ("lib.*", "lib.run"))
    assert len(result.findings) == 1


@pytest.mark.parametrize(
    "body",
    [
        "if flag:\n    from lib import run as start\nstart()",
        "if flag:\n    from lib import run as start\n"
        "else:\n    from safe import run as start\nstart()",
        "from lib import Service\ndef f(s: Service, flag):\n"
        "    if flag:\n        undo = s.rollback\n    undo()",
        "from lib import Service\nfrom safe import Journal\n"
        "def f(s: Service, h: Journal, flag):\n"
        "    undo = s.rollback if flag else h.commit\n    undo()",
    ],
)
def test_matching_candidate_prevents_pass_without_claiming_a_violation(body: str) -> None:
    result = _evaluate(body)
    assert result.verdict is RuleVerdict.INDETERMINATE
    assert result.reason and result.reason.code == "uncertain_symbol"
    assert not result.findings


@pytest.mark.parametrize(
    "body",
    [
        "if flag:\n    from safe import run as start\nstart()",
        "from library import run\nrun()",
        "import Lib\nLib.run()",
        "lib.run()",
        "def f(lib): lib.run()",
        "getattr(unknown, 'run')()",
    ],
)
def test_written_text_and_unrelated_candidates_never_match(body: str) -> None:
    result = _evaluate(body)
    assert result.verdict is RuleVerdict.PASS
    assert not result.coverage_gaps


@pytest.mark.parametrize("pattern", ["lib.*", "lib.run"])
@pytest.mark.parametrize("uncertain_first", [True, False])
def test_possible_match_does_not_mask_confirmed_import_or_call(
    pattern: str, uncertain_first: bool
) -> None:
    uncertain = "if flag:\n    from lib import run as maybe\nmaybe()\nmaybe()\n"
    confirmed = "import banned\nimport lib\nlib.run()\n"
    source = uncertain + confirmed if uncertain_first else confirmed + uncertain
    result = _evaluate(source, (pattern,), imports=("banned",))
    assert result.verdict is RuleVerdict.FAIL
    assert [finding.message_key for finding in result.findings] == [
        "boundary.forbidden_import",
        "boundary.forbidden_call",
    ]
    assert [gap.code for gap in result.coverage_gaps] == ["uncertain_symbol"]
