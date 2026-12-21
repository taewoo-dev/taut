from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence


class ScopeNames:
    def __init__(self) -> None:
        self.assigned: set[str] = set()
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()
        self.returns: list[ast.expr | None] = []


def _import_names(node: ast.Import | ast.ImportFrom) -> Iterator[str]:
    for alias in node.names:
        if isinstance(node, ast.Import):
            yield alias.asname or alias.name.partition(".")[0]
        elif alias.name != "*":
            yield alias.asname or alias.name


def collect_scope_names(statements: Sequence[ast.stmt]) -> ScopeNames:
    """Collect declarations and return expressions in one lexical traversal."""
    names = ScopeNames()
    stack: list[ast.AST] = list(reversed(statements))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                names.assigned.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.assigned.add(node.name)
        elif isinstance(node, (ast.Lambda, ast.Constant)):
            continue
        elif isinstance(node, ast.Global):
            names.globals.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            names.nonlocals.update(node.names)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.assigned.update(_import_names(node))
        else:
            if isinstance(node, ast.Return):
                names.returns.append(node.value)
            stack.extend(reversed(tuple(ast.iter_child_nodes(node))))
    return names
