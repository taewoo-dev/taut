from __future__ import annotations

import ast


def catches_import_error(handlers: list[ast.ExceptHandler]) -> bool:
    names = {"ImportError", "ModuleNotFoundError"}

    def catches(node: ast.expr | None) -> bool:
        if isinstance(node, ast.Name):
            return node.id in names
        if isinstance(node, ast.Tuple):
            return any(catches(item) for item in node.elts)
        return False

    return any(catches(handler.type) for handler in handlers)


def optional_import_nodes(tree: ast.Module) -> set[ast.Import | ast.ImportFrom]:
    result: set[ast.Import | ast.ImportFrom] = set()

    # A try or import can only occur in a statement suite. Traverse suites
    # directly, carrying optional context only through the protected body.
    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    while stack:
        node, optional = stack.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if optional:
                result.add(node)
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            optional = False
        if isinstance(node, (ast.Try, ast.TryStar)):
            protected = optional or catches_import_error(node.handlers)
            stack.extend((stmt, protected) for stmt in node.body)
            stack.extend(
                (stmt, optional) for stmt in (*node.handlers, *node.orelse, *node.finalbody)
            )
            continue
        stack.extend(
            (child, optional)
            for child in ast.iter_child_nodes(node)
            if isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case))
        )
    return result
