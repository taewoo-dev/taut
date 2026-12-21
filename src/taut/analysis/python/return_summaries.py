from __future__ import annotations

import ast
from collections.abc import Sequence

from taut.analysis.python.expression_summary import ExpressionSummarizer
from taut.domain.ids import SymbolId


def returned_mapping_keys(returns: Sequence[ast.expr | None]) -> tuple[str, ...] | None:
    if not returns:
        return None
    key_sets: list[set[str]] = []
    for value in returns:
        if not isinstance(value, ast.Dict) or any(key is None for key in value.keys):
            return None
        keys = {
            key.value
            for key in value.keys
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        }
        if len(keys) != len(value.keys):
            return None
        key_sets.append(keys)
    common = key_sets[0].copy()
    for keys in key_sets[1:]:
        common.intersection_update(keys)
    return tuple(sorted(common))


def resolved_return_symbols(
    returns: Sequence[ast.expr | None], summarizer: ExpressionSummarizer
) -> tuple[SymbolId, ...]:
    return tuple(
        sorted(
            {
                symbol
                for value in returns
                if value is not None
                for symbol in summarizer.symbols(value)
            }
        )
    )
