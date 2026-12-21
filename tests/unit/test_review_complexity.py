from __future__ import annotations

from taut.review.complexity import FunctionMetrics, analyze_complexity, compare_complexity


def _function(name: str, *, lines: int, branches: int = 0) -> str:
    return (
        f"def {name}():\n"
        + "    if ready: return\n" * branches
        + "    pass\n" * (lines - branches - 1)
    )


def test_reviews_only_growth_in_a_metric_over_its_limit() -> None:
    before = analyze_complexity(
        {
            "app.py": (
                _function("more_branches", lines=20, branches=9)
                + _function("longer", lines=100)
                + _function("shrinking", lines=130, branches=12)
                + _function("shifted", lines=120)
                + _function("removed", lines=150)
            ),
        }
    )
    after = analyze_complexity(
        {
            "app.py": (
                _function("more_branches", lines=19, branches=10)
                + _function("longer", lines=101)
                + _function("shrinking", lines=129, branches=11)
                + _function("shifted", lines=120, branches=1)
                + _function("below_threshold", lines=100, branches=9)
            ),
        }
    )
    assert compare_complexity(before, after) == [
        {
            "path": "app.py",
            "qualified_name": "more_branches",
            "line": 1,
            "lines": 19,
            "branches": 10,
            "previous_lines": 20,
            "previous_branches": 9,
        },
        {
            "path": "app.py",
            "qualified_name": "longer",
            "line": 20,
            "lines": 101,
            "branches": 0,
            "previous_lines": 100,
            "previous_branches": 0,
        },
    ]


def test_new_functions_in_source_order_with_duplicate_names_and_invalid_file() -> None:
    source = _function("handler", lines=105) + _function("handler", lines=12, branches=10)
    metrics = analyze_complexity({"z.py": source, "bad.py": "def (", "a.py": source})
    assert len(metrics) == 4
    changes = compare_complexity({}, metrics)
    assert [(row["path"], row["line"], row["qualified_name"]) for row in changes] == [
        ("a.py", 1, "handler"),
        ("a.py", 106, "handler#2"),
        ("z.py", 1, "handler"),
        ("z.py", 106, "handler#2"),
    ]
    assert all(row["previous_lines"] == row["previous_branches"] == 0 for row in changes)
    assert compare_complexity(metrics, metrics) == []


def test_nested_scopes_own_their_lines_and_branches() -> None:
    source = """\
class Api:
    @decorate
    async def request(self, items):
        @decorate
        def helper(item):
            if item:
                return item
        class Nested:
            def method(self):
                while ready:
                    break
        transform = lambda value: 1 if value else 0
        async for item in items:
            try:
                match item:
                    case None:
                        continue
                    case _:
                        return helper(item)
            except LookupError:
                return 0 if item else 1
"""
    metrics = analyze_complexity({"page.py": source})
    assert set(metrics.values()) == {
        FunctionMetrics("page.py", "Api.request", 3, 11, 5),
        FunctionMetrics("page.py", "Api.request.helper", 5, 3, 1),
        FunctionMetrics("page.py", "Api.request.Nested.method", 9, 3, 1),
    }


def test_skips_module_control_flow_and_counts_each_elif_once() -> None:
    source = """\
if active:
    def run(values):
        for value in values:
            if value:
                return True
            elif fallback:
                return False
"""
    assert list(analyze_complexity({"app.py": source}).values()) == [
        FunctionMetrics("app.py", "run", 2, 6, 3)
    ]
