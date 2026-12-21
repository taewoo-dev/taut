"""Function growth measurements shared by review and historical trends."""

from __future__ import annotations

import ast
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

_BRANCHES = (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.match_case)
_MAX_LINES = 100
_MIN_BRANCHES = 10


@dataclass(frozen=True, slots=True)
class FunctionMetrics:
    path: str
    qualified_name: str
    line: int
    lines: int
    branches: int


def analyze_complexity(sources: Mapping[str, str]) -> dict[str, FunctionMetrics]:
    """Measure each function once. The main analyzer owns parse diagnostics."""
    metrics: dict[str, FunctionMetrics] = {}
    for path, source in sources.items():
        try:
            tree = ast.parse(source, filename=path)
        except (SyntaxError, RecursionError, ValueError):
            continue
        for function in _functions(path, tree):
            metrics[f"{path}:{function.qualified_name}"] = function
    return metrics


def _functions(path: str, tree: ast.Module) -> Iterator[FunctionMetrics]:
    """Measure physical lines from def, excluding nested definitions and their decorators."""
    scopes: list[tuple[str, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef]]
    scopes = [("", tree)]
    while scopes:
        name, scope = scopes.pop()
        branches = nested_lines = 0
        occurrences: dict[str, int] = {}
        stack: list[ast.AST] = list(reversed(scope.body))
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Keep overloads, property setters and conditional definitions distinct.
                ordinal = occurrences[node.name] = occurrences.get(node.name, 0) + 1
                label = node.name if ordinal == 1 else f"{node.name}#{ordinal}"
                scopes.append((f"{name}.{label}" if name else label, node))
                first_line = node.decorator_list[0].lineno if node.decorator_list else node.lineno
                nested_lines += (node.end_lineno or node.lineno) - first_line + 1
            elif not isinstance(node, ast.Lambda):
                if isinstance(node, _BRANCHES):
                    branches += 1
                stack.extend(reversed(tuple(ast.iter_child_nodes(node))))
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            lines = (scope.end_lineno or scope.lineno) - scope.lineno + 1 - nested_lines
            yield FunctionMetrics(path, name, scope.lineno, lines, branches)


def compare_complexity(
    before: Mapping[str, FunctionMetrics], after: Mapping[str, FunctionMetrics]
) -> list[dict[str, str | int]]:
    """Report growth past 100 lines or to 10+ branches, including new functions."""
    changes: list[dict[str, str | int]] = []
    for key, current in after.items():
        previous = before.get(key)
        lines = previous.lines if previous else 0
        branches = previous.branches if previous else 0
        if (current.lines > _MAX_LINES and current.lines > lines) or (
            current.branches >= _MIN_BRANCHES and current.branches > branches
        ):
            changes.append(
                {
                    "path": current.path,
                    "qualified_name": current.qualified_name,
                    "line": current.line,
                    "lines": current.lines,
                    "branches": current.branches,
                    "previous_lines": lines,
                    "previous_branches": branches,
                }
            )
    changes.sort(key=lambda item: (item["path"], item["line"], item["qualified_name"]))
    return changes


@dataclass(frozen=True)
class ComplexityTotals:
    functions: int
    over_limit: int
    excess_lines: int
    excess_branches: int


def complexity_totals(sources: Mapping[str, str]) -> ComplexityTotals:
    functions = analyze_complexity(sources).values()
    return ComplexityTotals(
        len(functions),
        sum(f.lines > _MAX_LINES or f.branches >= _MIN_BRANCHES for f in functions),
        sum(max(0, f.lines - _MAX_LINES) for f in functions),
        sum(max(0, f.branches - _MIN_BRANCHES + 1) for f in functions),
    )
