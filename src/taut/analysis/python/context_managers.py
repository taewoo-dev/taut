"""Recognize generator contracts of the two standard contextlib decorators."""

from __future__ import annotations

import ast
from collections.abc import Callable

from taut.domain.ids import SymbolId


def _is_generator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    pending: list[ast.AST] = list(node.body)
    while pending:
        item = pending.pop()
        if isinstance(item, (ast.Yield, ast.YieldFrom)):
            return True
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(item))
    return False


def _return_subscript(annotation: ast.expr | None) -> ast.Subscript | None:
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        if len(annotation.value) > 1024:
            return None
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except (SyntaxError, ValueError, RecursionError):
            return None
    return annotation if isinstance(annotation, ast.Subscript) else None


def _yield_type(
    annotation: ast.Subscript, wrapper: SymbolId, asynchronous: bool
) -> ast.expr | None:
    module, _, name = wrapper.value.rpartition(".")
    if module not in {"typing", "typing_extensions", "collections.abc"}:
        return None
    args = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
    prefix = "Async" if asynchronous else ""
    if name == prefix + "Iterator" and len(args) == 1:
        return args[0]
    if name == prefix + "Generator" and 1 <= len(args) <= (2 if asynchronous else 3):
        return args[0]
    return None


def yielded_annotation(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    decorator: SymbolId,
    resolve: Callable[[ast.expr], SymbolId | None],
) -> ast.expr | None:
    asynchronous = isinstance(node, ast.AsyncFunctionDef)
    expected = "contextlib.asynccontextmanager" if asynchronous else "contextlib.contextmanager"
    if decorator.value != expected:
        return None
    annotation = _return_subscript(node.returns)
    if annotation is None or (wrapper := resolve(annotation.value)) is None:
        return None
    item = _yield_type(annotation, wrapper, asynchronous)
    return item if item is not None and _is_generator(node) else None
