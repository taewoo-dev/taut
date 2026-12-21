"""Value contracts for expressions whose operands have known Python types."""

from __future__ import annotations

import ast

from taut.analysis.contracts import TypeTarget, type_candidates
from taut.domain.ids import SymbolId

_STR = SymbolId("builtins.str")
_BYTES = SymbolId("builtins.bytes")
_INT = SymbolId("builtins.int")
_DATE = SymbolId("datetime.date")
_DATETIME = SymbolId("datetime.datetime")
_DELTA = SymbolId("datetime.timedelta")
_PATHS = (SymbolId("pathlib.Path"), SymbolId("pathlib.PosixPath"), SymbolId("pathlib.WindowsPath"))
_TEXT = (_STR, _BYTES)
_TEMPORAL = (_DATE, _DATETIME, _DELTA)
DEFAULT_TYPES = frozenset((*_TEXT, *_PATHS, *_TEMPORAL))

# Match both operands. A foreign operand can override the result through a
# reflected operator, even when the left operand is a familiar library type.
_RESULTS: dict[type[ast.operator], dict[tuple[SymbolId, SymbolId], SymbolId]] = {
    ast.Div: {
        **{(path, part): path for path in _PATHS for part in (_STR, *_PATHS)},
        **{(_STR, path): path for path in _PATHS},
    },
    ast.Add: {
        **{(text, text): text for text in _TEXT},
        **{(value, _DELTA): value for value in _TEMPORAL},
        **{(_DELTA, value): value for value in (_DATE, _DATETIME)},
    },
    ast.Sub: {
        **{(value, value): _DELTA for value in _TEMPORAL},
        **{(value, _DELTA): value for value in (_DATE, _DATETIME)},
    },
    ast.Mult: {
        **{(value, _INT): value for value in (*_TEXT, _DELTA)},
        **{(_INT, value): value for value in (*_TEXT, _DELTA)},
    },
}


def binary_result(
    op: ast.operator, left: TypeTarget | None, right: TypeTarget | None
) -> TypeTarget | None:
    rules = _RESULTS.get(type(op))
    if not rules or left is None or right is None:
        return None
    if isinstance(left, SymbolId) and isinstance(right, SymbolId):
        return rules.get((left, right))
    # A singleton tuple may still represent a nullable or conditional value.
    # Walk the fixed rules instead of multiplying potentially large unions.
    lhs = frozenset(type_candidates(left))
    rhs = frozenset(type_candidates(right))
    results = {result for (a, b), result in rules.items() if a in lhs and b in rhs}
    return tuple(sorted(results)) or None
