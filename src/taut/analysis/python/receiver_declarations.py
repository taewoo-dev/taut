"""Check instance dispatch and direct delegation before the project link step."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator

from taut.analysis.python.scope_flow import BindingState
from taut.domain.ids import SymbolId

DYNAMIC_HOOKS = frozenset(
    {"__new__", "__setattr__", "__getattribute__", "__getattr__", "__delattr__"}
)


def attribute_writes(node: ast.ClassDef) -> Counter[str] | None:
    """Count even possible writes through aliases, including nested functions."""
    writes: Counter[str] = Counter()
    for item in ast.walk(node):
        if isinstance(item, ast.Attribute):
            if item.attr in {"__dict__", "__setattr__", "__delattr__", "setattr", "delattr"}:
                return None
            if isinstance(item.ctx, (ast.Store, ast.Del)):
                writes[item.attr] += 1
        if isinstance(item, ast.Name) and item.id in {"setattr", "delattr"}:
            return None
    return writes


def declared_methods(
    node: ast.ClassDef,
    bindings: dict[str, BindingState],
    scopes: dict[ast.AST, SymbolId],
    declarations: Counter[str],
    hidden: set[str],
) -> Iterator[str]:
    if node.bases or node.keywords or node.decorator_list:
        return
    for method in node.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if method.decorator_list or method.name in hidden or declarations[method.name] != 1:
            continue
        if not (method.args.posonlyargs or method.args.args):
            continue
        binding = bindings.get(method.name)
        if (
            binding
            and binding.definite
            and len(binding.binding_ids) == 1
            and binding.alias_target == scopes[method]
        ):
            yield method.name


def _field_target(node: ast.expr, receiver: str) -> bool:
    if isinstance(node, ast.Tuple):
        return all(_field_target(item, receiver) for item in node.elts)
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == receiver
    )


def _setup(node: ast.stmt, receiver: str) -> bool:
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
        return True
    if not isinstance(node, ast.Assign) or not all(
        _field_target(target, receiver) for target in node.targets
    ):
        return False
    values = node.value.elts if isinstance(node.value, ast.Tuple) else [node.value]
    return all(isinstance(value, (ast.Name, ast.Constant)) for value in values)


def injected_pairs(method: ast.FunctionDef, receiver: str) -> Iterator[tuple[str, str]]:
    """Only equal-length literal tuples can transfer parameters by position."""
    for stmt in method.body:
        if not _setup(stmt, receiver):
            break
        if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
            continue
        target = stmt.targets[0]
        if not isinstance(target, ast.Tuple) or not isinstance(stmt.value, ast.Tuple):
            continue
        if len(target.elts) != len(stmt.value.elts):
            continue
        for field, source in zip(target.elts, stmt.value.elts, strict=True):
            if isinstance(field, ast.Attribute) and isinstance(source, ast.Name):
                yield field.attr, source.id


def delegated_initializer(method: ast.FunctionDef, receiver: str) -> ast.Name | None:
    """Accept only a single zero-argument super() call after simple field setup."""
    expr = next((stmt for stmt in method.body if not _setup(stmt, receiver)), None)
    if not isinstance(expr, ast.Expr) or not isinstance(expr.value, ast.Call):
        return None
    member = expr.value.func
    if not isinstance(member, ast.Attribute) or member.attr != "__init__":
        return None
    value = member.value
    if not isinstance(value, ast.Call) or value.args or value.keywords:
        return None
    if not isinstance(value.func, ast.Name) or value.func.id != "super":
        return None
    for part in ast.walk(method):
        if isinstance(part, ast.Attribute) and part.attr == "__init__" and part is not member:
            return None
        if isinstance(part, ast.Name) and part.id == "__class__":
            return None
        if isinstance(part, ast.arg) and part.arg == "__class__":
            return None
    return value.func
