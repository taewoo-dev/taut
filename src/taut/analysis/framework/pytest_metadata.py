"""Read static pytest declarations without importing or executing project code."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import cast

from taut.domain.facts import ExpressionSummary, GuardKind, ModuleFacts
from taut.domain.ids import SymbolId


def literal_strings(expression: ExpressionSummary) -> tuple[str, ...] | None:
    try:
        value = ast.literal_eval(expression.written)
    except (ValueError, SyntaxError):
        return None
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (tuple, list)):
        items = cast(tuple[object, ...] | list[object], value)
        strings = tuple(item for item in items if isinstance(item, str))
        return strings if len(strings) == len(items) else None
    return None


def plugin_names(module: ModuleFacts) -> tuple[tuple[str, ...], tuple[str, ...]]:
    names: set[str] = set()
    gaps: set[str] = set()
    bindings = [
        b for b in module.bindings if b.local_name == "pytest_plugins" and b.lexical_owner is None
    ]
    fields = [f for f in module.fields if f.name == "pytest_plugins" and f.owner_symbol is None]
    imported = any(
        (item.alias or item.imported_name.split(".")[-1]) == "pytest_plugins"
        and item.enclosing_symbol is None
        for item in module.imports
    )
    if (bindings or imported) and not fields:
        gaps.add(f"unresolved pytest_plugins: {module.module.id.value}")
    for field in fields:
        values = literal_strings(field.value) if field.value is not None else None
        if values is None or field.context.guard is not GuardKind.UNCONDITIONAL or len(fields) != 1:
            gaps.add(f"dynamic pytest_plugins: {module.module.id.value}")
        else:
            names.update(values)
    if any(call.ref.written_name.startswith("pytest_plugins.") for call in module.calls):
        gaps.add(f"mutated pytest_plugins: {module.module.id.value}")
    return tuple(sorted(names)), tuple(sorted(gaps))


@dataclass(frozen=True)
class MarkRequests:
    fixtures: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()


def _collect_mark(mark: ast.expr, aliases: dict[str, str], names: set[str], gaps: set[str]) -> None:
    func = mark.func if isinstance(mark, ast.Call) else mark
    written = ast.unparse(func)
    parts = written.split(".")
    canonical = ".".join((aliases.get(parts[0], ""), *parts[1:]))
    if not canonical.startswith("pytest.mark.") or len(canonical.split(".")) != 3:
        gaps.add("dynamic pytestmark")
    elif written.endswith(".parametrize"):
        gaps.add("module/class parametrization")
    elif written.endswith(".usefixtures"):
        if not isinstance(mark, ast.Call) or mark.keywords:
            gaps.add("dynamic usefixtures")
            return
        for arg in mark.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                names.add(arg.value)
            else:
                gaps.add("dynamic usefixtures")


def module_marks(module: ModuleFacts, owner: SymbolId | None = None) -> MarkRequests:
    """Ordinary static marks do not request fixtures; usefixtures does."""
    names: set[str] = set()
    gaps: set[str] = set()
    fields = [f for f in module.fields if f.name == "pytestmark" and f.owner_symbol == owner]
    imported = any(
        (item.alias or item.imported_name.split(".")[-1]) == "pytestmark"
        and item.enclosing_symbol == owner
        for item in module.imports
    )
    if imported or len(fields) > 1:
        gaps.add("dynamic pytestmark")
    if not fields:
        return MarkRequests(gaps=tuple(sorted(gaps)))
    aliases = {
        item.alias or item.imported_name.split(".")[-1]: item.imported_name
        for item in module.imports
        if item.enclosing_symbol is None and item.context.guard is GuardKind.UNCONDITIONAL
    }
    for field in fields:
        if field.value is None or field.context.guard is not GuardKind.UNCONDITIONAL:
            gaps.add("dynamic pytestmark")
            continue
        try:
            node = ast.parse(field.value.written, mode="eval").body
        except SyntaxError:
            gaps.add("dynamic pytestmark")
            continue
        nodes = node.elts if isinstance(node, (ast.Tuple, ast.List)) else [node]
        for mark in nodes:
            _collect_mark(mark, aliases, names, gaps)
    return MarkRequests(tuple(sorted(names)), tuple(sorted(gaps)))


def mock_parameters(module: ModuleFacts, function: SymbolId) -> int:
    """Count positional arguments injected by ordinary unittest.mock patch decorators."""
    count = 0
    for decorator in module.decorators:
        if decorator.decorated_symbol != function or decorator.ref.symbol is None:
            continue
        symbol = decorator.ref.symbol.value
        if symbol not in {"unittest.mock.patch", "unittest.mock.patch.object"}:
            continue
        arguments = decorator.arguments
        position = 1 if symbol == "unittest.mock.patch" else 2
        replacement = next((arg.value for arg in arguments if arg.name == "new"), None)
        if replacement is None and len(arguments) > position and arguments[position].name is None:
            replacement = arguments[position].value
        if replacement is None or any(
            s.value == "unittest.mock.DEFAULT" for s in replacement.symbols
        ):
            count += 1
    return count
