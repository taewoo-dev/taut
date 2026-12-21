"""Count unresolved or lexical-only calls without emitting names, source, or paths.

The two dimensions describe engine evidence and syntax independently. Name categories
describe binding forms in the same lexical scope, not which value reached a call.
"""

from __future__ import annotations

import argparse
import ast
import json
import warnings
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path

from taut.check_runtime import discover_check_sources, prepare_check_runtime
from taut.check_service import CheckRequest, ResidentCheckSession
from taut.domain.facts import ResolutionState
from taut.domain.location import ConfigPath, ProjectPath
from taut.domain.snapshot import AnalysisSnapshot, lexical_only

type Span = tuple[int, int, int, int]
type Scope = dict[str, set[str]]
type Row = Sequence[object]
type Profile = dict[str, object]
_STATES = frozenset(state.value for state in ResolutionState) | {"lexical"}
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _scope(node: ast.AST, outer: Scope) -> Scope:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        args = node.args
        return {
            arg.arg: {"parameter"}
            for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
            if arg is not None
        }
    if isinstance(node, (ast.ClassDef, *_COMPREHENSIONS)):
        return {}
    return outer


def _body(parent: ast.AST, child: ast.AST) -> bool:
    if isinstance(parent, ast.Lambda):
        return child is parent.body
    return isinstance(child, ast.stmt) or isinstance(parent, _COMPREHENSIONS)


def _binding(parent: ast.AST) -> str:
    if isinstance(parent, ast.withitem):
        return "with"
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
        return "iteration"
    if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
        return "assignment"
    return "other"


def _named_receiver(name: str, scope: Scope) -> str:
    origins = scope.get(name) or {"other"}
    kind = next(iter(origins)) if len(origins) == 1 else "mixed"
    return kind + "_receiver"


def _syntax(node: ast.Call, scope: Scope) -> str:
    if isinstance(node.func, ast.Name):
        return "named_call"
    member = isinstance(node.func, ast.Attribute)
    value = node.func.value if isinstance(node.func, ast.Attribute) else node.func
    if isinstance(value, ast.Subscript):
        return "subscript"
    if isinstance(value, ast.Await) and isinstance(value.value, ast.Call):
        return "awaited_call_result"
    if isinstance(value, ast.Call):
        return "call_result_method" if member else "call_result_invoked"
    if isinstance(value, ast.Attribute):
        return "attribute_chain"
    if isinstance(value, ast.Name):
        return _named_receiver(value.id, scope)
    return "expression_receiver" if member else "expression_callee"


def _index(source: str) -> dict[Span, str]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source)
    calls: list[tuple[ast.Call, Scope]] = []
    stack: list[tuple[ast.AST, Scope]] = [(tree, {})]
    while stack:
        node, outer = stack.pop()
        inner = _scope(node, outer)
        if isinstance(node, ast.Call):
            calls.append((node, outer))
        for child in ast.iter_child_nodes(node):
            scope = inner if inner is not outer and _body(node, child) else outer
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                scope.setdefault(child.id, set()).add(_binding(node))
            stack.append((child, scope))
    index: dict[Span, str] = {}
    for call, bindings in calls:
        if call.end_lineno is not None and call.end_col_offset is not None:
            span = call.lineno, call.col_offset + 1, call.end_lineno - 1, call.end_col_offset
            index[span] = "unmatched" if span in index else _syntax(call, bindings)
    return index


def _site(row: Row) -> tuple[str, str, Span]:
    if len(row) != 10:
        raise ValueError("expected a ten-column call record")
    path, line, col, _, state, _, _, _, end, offset = row
    if not isinstance(path, str) or not isinstance(state, str) or state not in _STATES:
        raise ValueError("invalid call path or resolution state")
    if not (
        isinstance(line, int)
        and isinstance(col, int)
        and isinstance(end, int)
        and isinstance(offset, int)
    ):
        raise ValueError("invalid call coordinates")
    return path, state, (line, col, end, offset)


def _profile(rows: Iterable[Row], read: Callable[[str], str]) -> Profile:
    pending: dict[str, list[tuple[str, Span]]] = defaultdict(list)
    total = 0
    for row in rows:
        path, state, span = _site(row)
        total += 1
        if state != "resolved":
            pending[path].append((state, span))
    by_state: Counter[str] = Counter()
    by_syntax: Counter[str] = Counter()
    cross: dict[str, Counter[str]] = defaultdict(Counter)
    for path, sites in pending.items():
        try:
            index = _index(read(path))
        except (OSError, ValueError, RecursionError, SyntaxError):
            index = {}
        for state, span in sites:
            syntax = index.get(span, "unmatched")
            by_state[state] += 1
            by_syntax[syntax] += 1
            cross[state][syntax] += 1
    return {
        "calls": total,
        "gaps": by_state.total(),
        "unmatched": by_syntax["unmatched"],
        "by_state": dict(by_state),
        "by_syntax": dict(by_syntax),
        "by_state_and_syntax": {state: dict(counts) for state, counts in cross.items()},
    }


def profile_rows(project: Path, rows: Iterable[Row]) -> Profile:
    """Profile saved rows against the matching checkout.

    Records contain relative path, one-based start line and column, written name,
    state (including lexical), symbol, candidates, scope and zero-based end line
    and column. Columns are UTF-8 byte offsets, as in Python's AST.
    """
    root = project.resolve()

    def read(path: str) -> str:
        source = (root / ProjectPath(path).value).resolve()
        if not source.is_relative_to(root) or source.suffix not in {".py", ".pyi"}:
            raise ValueError("expected a Python file inside the project")
        return source.read_text()

    return _profile(rows, read)


def _rows(snapshot: AnalysisSnapshot) -> Iterator[Row]:
    for module in snapshot.modules.values():
        functions = {f.symbol_id for f in module.functions}
        classes = {c.symbol_id for c in module.classes}
        for call in module.calls:
            loc = call.location
            state = "lexical" if lexical_only(call, functions, classes) else call.ref.state.value
            yield (
                loc.path.value,
                loc.display_line,
                loc.display_column,
                None,
                state,
                None,
                None,
                None,
                loc.end_line,
                loc.end_column,
            )


def profile_project(project: Path, config: Path | None = None) -> Profile:
    root = project.resolve()
    path = ConfigPath(config.resolve().as_posix()) if config else None
    runtime = prepare_check_runtime(root, path)
    sources = discover_check_sources(runtime)
    with ResidentCheckSession(root) as session:
        check = session.check(CheckRequest(root, path), runtime=runtime, sources=sources)
        snapshot = session.last_snapshot
        if snapshot is None or check.report is None:
            return {"check_exit": check.exit_code, "complete": False}
        # Reuse the exact source snapshot, even if the worktree changes during analysis.
        texts = {item.path.value: item.content for item in sources.discovery.sources}
        data = _profile(_rows(snapshot), texts.__getitem__)
        complete = (
            check.exit_code in (0, 1)
            and not check.report.engine_issues
            and check.report.assurance.complete
            and snapshot.coverage.complete_modules == snapshot.coverage.requested_sources
            and data["unmatched"] == 0
        )
        return {**data, "check_exit": check.exit_code, "complete": complete}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args(argv)
    try:
        data = profile_project(args.project, args.config)
    except (OSError, ValueError):
        # Configuration errors may include project paths or fragments of user code.
        data = {"check_exit": None, "complete": False, "error": "input_or_configuration"}
    print(json.dumps(data, sort_keys=True))
    return 0 if data["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
